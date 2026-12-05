package llm

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"
)

type Message struct {
	Role    string `json:"role"`
	Content string `json:"content"`
}

type Usage struct {
	PromptTokens     int
	CompletionTokens int
	TotalTokens      int
	Estimated        bool
}

type Chatter interface {
	Chat(ctx context.Context, msgs []Message) (string, Usage, error)
}

type Client struct {
	cfg       Config
	hc        *http.Client
	retryBase time.Duration
}

func New(cfg Config) *Client {
	if cfg.Timeout <= 0 {
		cfg.Timeout = 120 * time.Second
	}
	if cfg.MaxRetries < 0 {
		cfg.MaxRetries = 0
	}
	if cfg.MaxTokens <= 0 {
		cfg.MaxTokens = 4096
	}
	return &Client{cfg: cfg, hc: &http.Client{Timeout: cfg.Timeout}, retryBase: 500 * time.Millisecond}
}

type chatRequest struct {
	Model       string    `json:"model"`
	Messages    []Message `json:"messages"`
	Temperature float64   `json:"temperature"`
	MaxTokens   int       `json:"max_tokens"`
}

type chatResponse struct {
	Choices []struct {
		Message Message `json:"message"`
	} `json:"choices"`
	Usage *struct {
		PromptTokens     int `json:"prompt_tokens"`
		CompletionTokens int `json:"completion_tokens"`
		TotalTokens      int `json:"total_tokens"`
	} `json:"usage"`
	Error *struct {
		Message string `json:"message"`
	} `json:"error"`
}

type httpError struct {
	status     int
	body       string
	retryAfter time.Duration
}

func (e *httpError) Error() string {
	return fmt.Sprintf("HTTP %d: %s", e.status, e.body)
}

// permanentError marca fallos de contrato (respuesta 200 inválida) que no
// mejoran reintentando.
type permanentError struct{ err error }

func (e *permanentError) Error() string { return e.err.Error() }
func (e *permanentError) Unwrap() error { return e.err }

func (c *Client) Chat(ctx context.Context, msgs []Message) (string, Usage, error) {
	body, err := json.Marshal(chatRequest{
		Model: c.cfg.Model, Messages: msgs,
		Temperature: c.cfg.Temperature, MaxTokens: c.cfg.MaxTokens,
	})
	if err != nil {
		return "", Usage{}, err
	}
	url := strings.TrimRight(c.cfg.BaseURL, "/") + "/chat/completions"

	var lastErr error
	for attempt := 0; attempt <= c.cfg.MaxRetries; attempt++ {
		if attempt > 0 {
			delay := c.retryBase << (attempt - 1)
			if he, ok := lastErr.(*httpError); ok && he.retryAfter > delay {
				delay = he.retryAfter
			}
			select {
			case <-ctx.Done():
				return "", Usage{}, ctx.Err()
			case <-time.After(delay):
			}
		}
		content, usage, err := c.do(ctx, url, body, msgs)
		if err == nil {
			return content, usage, nil
		}
		lastErr = err
		if !retryable(err) {
			break
		}
	}
	return "", Usage{}, fmt.Errorf("llm: %s", c.redact(lastErr.Error()))
}

func (c *Client) do(ctx context.Context, url string, body []byte, msgs []Message) (string, Usage, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(body))
	if err != nil {
		return "", Usage{}, err
	}
	req.Header.Set("Content-Type", "application/json")
	if c.cfg.APIKey != "" {
		req.Header.Set("Authorization", "Bearer "+c.cfg.APIKey)
	}
	resp, err := c.hc.Do(req)
	if err != nil {
		return "", Usage{}, err
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if err != nil {
		return "", Usage{}, err
	}

	if resp.StatusCode != http.StatusOK {
		he := &httpError{status: resp.StatusCode, body: snippet(string(data), 300)}
		if ra := resp.Header.Get("Retry-After"); ra != "" {
			if secs, err := strconv.Atoi(ra); err == nil && secs >= 0 {
				he.retryAfter = time.Duration(secs) * time.Second
			}
		}
		return "", Usage{}, he
	}

	var cr chatResponse
	if err := json.Unmarshal(data, &cr); err != nil {
		return "", Usage{}, &permanentError{fmt.Errorf("respuesta no-JSON del endpoint (revisa --base-url): %w", err)}
	}
	if cr.Error != nil {
		return "", Usage{}, &permanentError{fmt.Errorf("error del endpoint: %s", cr.Error.Message)}
	}
	if len(cr.Choices) == 0 {
		return "", Usage{}, &permanentError{fmt.Errorf("respuesta sin choices")}
	}
	content := cr.Choices[0].Message.Content
	var usage Usage
	if cr.Usage != nil && cr.Usage.TotalTokens > 0 {
		usage = Usage{
			PromptTokens: cr.Usage.PromptTokens, CompletionTokens: cr.Usage.CompletionTokens,
			TotalTokens: cr.Usage.TotalTokens,
		}
	} else {
		usage = estimateUsage(msgs, content)
	}
	return content, usage, nil
}

func retryable(err error) bool {
	switch e := err.(type) {
	case *permanentError:
		return false
	case *httpError:
		return e.status == http.StatusTooManyRequests || e.status >= 500
	default:
		return true // error de red
	}
}

// redact evita que la API key aparezca en mensajes de error (p.ej. si el
// endpoint la refleja en el cuerpo de una respuesta de error).
func (c *Client) redact(s string) string {
	// keys cortas (tests, placeholders) destruirían el mensaje con ReplaceAll
	if len(c.cfg.APIKey) >= 8 {
		return strings.ReplaceAll(s, c.cfg.APIKey, "[REDACTED]")
	}
	return s
}

func estimateUsage(msgs []Message, response string) Usage {
	prompt := 0
	for _, m := range msgs {
		prompt += (len(m.Role) + len(m.Content)) / 4
	}
	completion := len(response) / 4
	return Usage{PromptTokens: prompt, CompletionTokens: completion, TotalTokens: prompt + completion, Estimated: true}
}

func snippet(s string, max int) string {
	s = strings.TrimSpace(s)
	if len(s) <= max {
		return s
	}
	return s[:max] + "…"
}
