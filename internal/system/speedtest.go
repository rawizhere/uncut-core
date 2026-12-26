package system

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"time"
)

type SpeedtestResult struct {
	LatencyMS    float64
	DownloadMbps float64
	UploadMbps   float64
	TestEndpoint string
	TestedAt     time.Time
}

type zeroReader struct{}

func (zeroReader) Read(p []byte) (int, error) {
	clear(p)
	return len(p), nil
}

func RunSpeedtest(ctx context.Context) (*SpeedtestResult, error) {
	client := &http.Client{Timeout: 45 * time.Second}
	return runSpeedtest(ctx, client, "https://speed.cloudflare.com", 50*1024*1024, 25*1024*1024)
}

func runSpeedtest(ctx context.Context, client *http.Client, endpoint string, dlBytes, ulBytes int64) (*SpeedtestResult, error) {
	res := &SpeedtestResult{
		TestEndpoint: "Cloudflare Edge Anycast",
		TestedAt:     time.Now(),
	}

	var totalLatency time.Duration
	succeeded := 0
	for range 3 {
		start := time.Now()
		reqPing, err := http.NewRequestWithContext(ctx, http.MethodGet, endpoint+"/__down?bytes=0", nil)
		if err != nil {
			continue
		}
		resp, err := client.Do(reqPing)
		if err != nil {
			continue
		}
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode == http.StatusOK {
			totalLatency += time.Since(start)
			succeeded++
		}
	}
	if succeeded > 0 {
		res.LatencyMS = float64(totalLatency.Microseconds()) / float64(succeeded*1000)
	}

	reqDL, err := http.NewRequestWithContext(ctx, http.MethodGet, fmt.Sprintf("%s/__down?bytes=%d", endpoint, dlBytes), nil)
	if err != nil {
		return nil, fmt.Errorf("create download request: %w", err)
	}
	startDL := time.Now()
	respDL, err := client.Do(reqDL)
	if err != nil {
		return nil, fmt.Errorf("download test failed: %w", err)
	}
	if respDL.StatusCode != http.StatusOK {
		_ = respDL.Body.Close()
		return nil, fmt.Errorf("download test returned HTTP %d", respDL.StatusCode)
	}
	buf := make([]byte, 64*1024)
	readBytes, err := io.CopyBuffer(io.Discard, respDL.Body, buf)
	_ = respDL.Body.Close()
	if err != nil {
		return nil, fmt.Errorf("read download stream: %w", err)
	}
	if dlDuration := time.Since(startDL).Seconds(); dlDuration > 0 {
		res.DownloadMbps = (float64(readBytes*8) / 1e6) / dlDuration
	}

	reqUL, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint+"/__up", io.LimitReader(zeroReader{}, ulBytes))
	if err != nil {
		return nil, fmt.Errorf("create upload request: %w", err)
	}
	reqUL.ContentLength = ulBytes
	reqUL.Header.Set("Content-Type", "application/octet-stream")

	startUL := time.Now()
	respUL, err := client.Do(reqUL)
	if err != nil {
		return nil, fmt.Errorf("upload test failed: %w", err)
	}
	_, _ = io.Copy(io.Discard, respUL.Body)
	_ = respUL.Body.Close()
	if respUL.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("upload test returned HTTP %d", respUL.StatusCode)
	}
	if ulDuration := time.Since(startUL).Seconds(); ulDuration > 0 {
		res.UploadMbps = (float64(ulBytes*8) / 1e6) / ulDuration
	}

	return res, nil
}
