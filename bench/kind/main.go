package main

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"math"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"time"
)

type kubeconfigJSON struct {
	Clusters []struct {
		Cluster struct {
			Server string `json:"server"`
			CAData string `json:"certificate-authority-data"`
		} `json:"cluster"`
	} `json:"clusters"`
	Users []struct {
		User struct {
			CertData string `json:"client-certificate-data"`
			KeyData  string `json:"client-key-data"`
		} `json:"user"`
	} `json:"users"`
}

type LatencyStats struct {
	Samples int     `json:"samples"`
	MinMs   float64 `json:"min_ms"`
	MeanMs  float64 `json:"mean_ms"`
	P50Ms   float64 `json:"p50_ms"`
	P95Ms   float64 `json:"p95_ms"`
	P99Ms   float64 `json:"p99_ms"`
	MaxMs   float64 `json:"max_ms"`
}

type RunResult struct {
	Run            int          `json:"run"`
	Cold           LatencyStats `json:"cold"`
	Warm           LatencyStats `json:"warm"`
	ColdAllowed    int          `json:"cold_allowed"`
	WarmAllowed    int          `json:"warm_allowed"`
	MutatedSha256  int          `json:"mutated_sha256_count"`
}

type KindBenchReport struct {
	Timestamp     string      `json:"timestamp"`
	Cluster       string      `json:"cluster"`
	OS            string      `json:"os"`
	Arch          string      `json:"arch"`
	TimerNote     string      `json:"os_timer_note"`
	ColdImages    int         `json:"cold_images"`
	WarmRequests  int         `json:"warm_requests"`
	Runs          []RunResult `json:"runs"`
}

func calcStats(durations []float64) LatencyStats {
	if len(durations) == 0 {
		return LatencyStats{}
	}
	s := append([]float64(nil), durations...)
	sort.Float64s(s)
	sum := 0.0
	for _, v := range s {
		sum += v
	}
	pct := func(p float64) float64 {
		idx := int(math.Ceil((p/100.0)*float64(len(s)))) - 1
		if idx < 0 {
			idx = 0
		}
		if idx >= len(s) {
			idx = len(s) - 1
		}
		return math.Round(s[idx]*1000) / 1000
	}
	return LatencyStats{
		Samples: len(s),
		MinMs:   math.Round(s[0]*1000) / 1000,
		MeanMs:  math.Round((sum/float64(len(s)))*1000) / 1000,
		P50Ms:   pct(50),
		P95Ms:   pct(95),
		P99Ms:   pct(99),
		MaxMs:   math.Round(s[len(s)-1]*1000) / 1000,
	}
}

func buildK8sClient() (*http.Client, string, error) {
	out, err := exec.Command("kubectl", "config", "view", "--raw", "--minify", "-o", "json").Output()
	if err != nil {
		return nil, "", fmt.Errorf("kubectl config view failed: %w", err)
	}
	var kc kubeconfigJSON
	if err := json.Unmarshal(out, &kc); err != nil {
		return nil, "", err
	}
	if len(kc.Clusters) == 0 || len(kc.Users) == 0 {
		return nil, "", fmt.Errorf("incomplete kubeconfig output")
	}
	caPEM, err := base64.StdEncoding.DecodeString(kc.Clusters[0].Cluster.CAData)
	if err != nil {
		return nil, "", err
	}
	certPEM, err := base64.StdEncoding.DecodeString(kc.Users[0].User.CertData)
	if err != nil {
		return nil, "", err
	}
	keyPEM, err := base64.StdEncoding.DecodeString(kc.Users[0].User.KeyData)
	if err != nil {
		return nil, "", err
	}

	caPool := x509.NewCertPool()
	if !caPool.AppendCertsFromPEM(caPEM) {
		return nil, "", fmt.Errorf("failed to append cluster CA cert")
	}
	clientCert, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		return nil, "", err
	}
	tr := &http.Transport{
		TLSClientConfig: &tls.Config{
			RootCAs:      caPool,
			Certificates: []tls.Certificate{clientCert},
			MinVersion:   tls.VersionTLS12,
		},
	}
	return &http.Client{Transport: tr, Timeout: 15 * time.Second}, strings.TrimRight(kc.Clusters[0].Cluster.Server, "/"), nil
}

func submitDryRunPod(client *http.Client, apiServer, namespace, podName, imageRef string) (float64, bool, error) {
	podPayload := fmt.Sprintf(`{
		"apiVersion": "v1",
		"kind": "Pod",
		"metadata": {"name": %q, "namespace": %q},
		"spec": {
			"containers": [{"name": "app", "image": %q}]
		}
	}`, podName, namespace, imageRef)
	url := fmt.Sprintf("%s/api/v1/namespaces/%s/pods?dryRun=All", apiServer, namespace)

	start := time.Now()
	req, err := http.NewRequest(http.MethodPost, url, bytes.NewBufferString(podPayload))
	if err != nil {
		return 0, false, err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := client.Do(req)
	elapsedMs := float64(time.Since(start).Microseconds()) / 1000.0
	if err != nil {
		return elapsedMs, false, err
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()

	if resp.StatusCode != http.StatusCreated && resp.StatusCode != http.StatusOK {
		return elapsedMs, false, fmt.Errorf("status %d: %s", resp.StatusCode, string(body))
	}
	var podOut struct {
		Spec struct {
			Containers []struct {
				Image string `json:"image"`
			} `json:"containers"`
		} `json:"spec"`
	}
	mutated := false
	if json.Unmarshal(body, &podOut) == nil && len(podOut.Spec.Containers) > 0 {
		mutated = strings.Contains(podOut.Spec.Containers[0].Image, "@sha256:")
	}
	return elapsedMs, mutated, nil
}

func main() {
	var (
		coldCount int
		warmCount int
		namespace string
		warmImage string
		outPath   string
	)
	flag.IntVar(&coldCount, "cold-images", 20, "Number of distinct attested images for cold requests")
	flag.IntVar(&warmCount, "warm-requests", 100, "Number of warm dry-run pod requests")
	flag.StringVar(&namespace, "namespace", "prod", "Target Kubernetes namespace")
	flag.StringVar(&warmImage, "warm-image", "localhost:5001/sample-app:v1.0.0", "Signed/attested image for warm path")
	flag.StringVar(&outPath, "out", filepath.Join("bench", "results", "kind-cluster-bench.json"), "Output JSON file path")
	flag.Parse()

	client, apiServer, err := buildK8sClient()
	if err != nil {
		fmt.Printf("FATAL: %v\n", err)
		os.Exit(1)
	}

	fmt.Println("=================================================================")
	fmt.Println("  AEGISCHAIN REAL KIND CLUSTER BENCHMARK (2 INDEPENDENT RUNS)")
	fmt.Println("=================================================================")
	fmt.Printf("API Server: %s | Namespace: %s | Cold images: %d | Warm requests: %d\n",
		apiServer, namespace, coldCount, warmCount)
	fmt.Printf("OS/Arch: %s/%s (Windows QPC/kernel timer granularity + local Docker/WSL2 VM bridge applies)\n\n",
		runtime.GOOS, runtime.GOARCH)

	var runs []RunResult
	for runIdx := 1; runIdx <= 2; runIdx++ {
		if runIdx > 1 {
			fmt.Println("Restarting admission webhook deployment to clear in-process cache before Run 2...")
			if out, err := exec.Command("kubectl", "rollout", "restart", "deployment/aegischain-aegischain", "-n", "aegischain-system").CombinedOutput(); err != nil {
				fmt.Printf("FATAL: rollout restart failed: %v (%s)\n", err, string(out))
				os.Exit(1)
			}
			if out, err := exec.Command("kubectl", "rollout", "status", "deployment/aegischain-aegischain", "-n", "aegischain-system", "--timeout=120s").CombinedOutput(); err != nil {
				fmt.Printf("FATAL: rollout status failed: %v (%s)\n", err, string(out))
				os.Exit(1)
			}
			time.Sleep(2 * time.Second)
		}

		coldDurs := make([]float64, 0, coldCount)
		coldAllowed := 0
		mutatedCount := 0
		for i := 1; i <= coldCount; i++ {
			img := fmt.Sprintf("localhost:5001/bench-cold-%d:v1.0.0", i)
			dur, mutated, err := submitDryRunPod(client, apiServer, namespace, fmt.Sprintf("bench-cold-%d-%d", runIdx, i), img)
			if err != nil {
				fmt.Printf("Run %d cold[%d] ERROR: %v\n", runIdx, i, err)
				os.Exit(1)
			}
			coldAllowed++
			if mutated {
				mutatedCount++
			}
			coldDurs = append(coldDurs, dur)
		}

		// Prime warm image once, then time warmCount requests
		if _, _, err := submitDryRunPod(client, apiServer, namespace, fmt.Sprintf("bench-warm-prime-%d", runIdx), warmImage); err != nil {
			fmt.Printf("Run %d warm prime ERROR: %v\n", runIdx, err)
			os.Exit(1)
		}
		warmDurs := make([]float64, 0, warmCount)
		warmAllowed := 0
		for i := 1; i <= warmCount; i++ {
			dur, mutated, err := submitDryRunPod(client, apiServer, namespace, fmt.Sprintf("bench-warm-%d-%d", runIdx, i), warmImage)
			if err != nil {
				fmt.Printf("Run %d warm[%d] ERROR: %v\n", runIdx, i, err)
				os.Exit(1)
			}
			warmAllowed++
			if mutated {
				mutatedCount++
			}
			warmDurs = append(warmDurs, dur)
		}

		coldStats := calcStats(coldDurs)
		warmStats := calcStats(warmDurs)
		runs = append(runs, RunResult{
			Run:           runIdx,
			Cold:          coldStats,
			Warm:          warmStats,
			ColdAllowed:   coldAllowed,
			WarmAllowed:   warmAllowed,
			MutatedSha256: mutatedCount,
		})
		fmt.Printf("RUN %d:\n", runIdx)
		fmt.Printf("  Cold (%d distinct attested images): p50=%.3fms  p95=%.3fms  p99=%.3fms  (min=%.3fms max=%.3fms, allowed=%d/%d)\n",
			coldStats.Samples, coldStats.P50Ms, coldStats.P95Ms, coldStats.P99Ms, coldStats.MinMs, coldStats.MaxMs, coldAllowed, coldCount)
		fmt.Printf("  Warm (%d cached dry-run requests):  p50=%.3fms  p95=%.3fms  p99=%.3fms  (min=%.3fms max=%.3fms, allowed=%d/%d, @sha256_mutated=%d)\n",
			warmStats.Samples, warmStats.P50Ms, warmStats.P95Ms, warmStats.P99Ms, warmStats.MinMs, warmStats.MaxMs, warmAllowed, warmCount, mutatedCount)
	}

	report := KindBenchReport{
		Timestamp:    time.Now().UTC().Format(time.RFC3339),
		Cluster:      "kind-aegischain-cluster",
		OS:           runtime.GOOS,
		Arch:         runtime.GOARCH,
		TimerNote:    "Measured end-to-end across Windows host -> kind kube-apiserver -> cert-manager TLS mutating + validating webhooks -> aegis-registry:5000. Windows Go time.Now() QPC resolution (~0.5us) and Docker Desktop WSL2 VM bridge jitter apply; sub-millisecond in-process deltas may floor to 0.00ms when timer ticks align.",
		ColdImages:   coldCount,
		WarmRequests: warmCount,
		Runs:         runs,
	}
	b, _ := json.MarshalIndent(report, "", "  ")
	_ = os.WriteFile(outPath, b, 0600)
	fmt.Printf("\nSaved: %s\n", outPath)
}
