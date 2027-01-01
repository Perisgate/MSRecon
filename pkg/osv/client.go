package osv

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"time"
)

type Package struct {
	Name      string `json:"name"`
	Ecosystem string `json:"ecosystem"`
}

type Vulnerability struct {
	Withdrawn string   `json:"withdrawn,omitempty"`
	ID        string   `json:"id"`
	Summary   string   `json:"summary"`
	Details   string   `json:"details"`
	Aliases   []string `json:"aliases"`
}

type queryRequest struct {
	Package   Package `json:"package"`
	Version   string  `json:"version"`
	PageToken string  `json:"page_token,omitempty"`
}

type queryResponse struct {
	Vulns         []Vulnerability `json:"vulns"`
	NextPageToken string          `json:"next_page_token"`
}

type Client struct {
	httpClient *http.Client
}

func NewClient() *Client {
	return &Client{
		httpClient: &http.Client{Timeout: 30 * time.Second},
	}
}

func (c *Client) Query(
	ctx context.Context,
	ecosystem, name, version string,
) ([]Vulnerability, error) {
	if ecosystem == "" || name == "" || version == "" {
		return nil, fmt.Errorf("ecosystem, name and version are required")
	}

	input := queryRequest{
		Package: Package{Name: name, Ecosystem: ecosystem},
		Version: version,
	}

	var all []Vulnerability
	seenTokens := make(map[string]bool)

	for {
		page, err := c.queryPage(ctx, input)
		if err != nil {
			// ผลบางส่วนพร้อม error หมายถึงตรวจยังไม่ครบ
			return all, err
		}
		all = append(all, page.Vulns...)

		if page.NextPageToken == "" {
			return all, nil
		}
		if seenTokens[page.NextPageToken] {
			return all, fmt.Errorf("OSV returned a repeated page token")
		}
		seenTokens[page.NextPageToken] = true
		input.PageToken = page.NextPageToken
	}
}

func (c *Client) queryPage(
	ctx context.Context,
	input queryRequest,
) (queryResponse, error) {
	var result queryResponse

	body, err := json.Marshal(input)
	if err != nil {
		return result, err
	}

	req, err := http.NewRequestWithContext(
		ctx,
		http.MethodPost,
		"https://api.osv.dev/v1/query",
		bytes.NewReader(body),
	)
	if err != nil {
		return result, err
	}
	req.Header.Set("Content-Type", "application/json")

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return result, fmt.Errorf("query OSV: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return result, fmt.Errorf("OSV returned HTTP %d", resp.StatusCode)
	}
	if err := json.NewDecoder(resp.Body).Decode(&result); err != nil {
		return result, fmt.Errorf("decode OSV response: %w", err)
	}
	return result, nil
}
