package api

import (
	"context"
	"net/http"
)

type Severity string

const (
	SeverityInfo     Severity = "INFO"
	SeverityLow      Severity = "LOW"
	SeverityMedium   Severity = "MEDIUM"
	SeverityHigh     Severity = "HIGH"
	SeverityCritical Severity = "CRITICAL"
)

func (s Severity) Score() float64 {
	switch s {
	case SeverityCritical:
		return 25.0
	case SeverityHigh:
		return 15.0
	case SeverityMedium:
		return 8.0
	case SeverityLow:
		return 3.0
	default:
		return 1.0
	}
}

type Target struct {
	Domain    string
	URL       string
	Scheme    string
	SSHTarget string
}

type TargetRef struct {
	Domain string `json:"domain"`
	IP     string `json:"ip,omitempty"`
}

type Resource struct {
	URL        string `json:"url,omitempty"`
	Host       string `json:"host,omitempty"`
	Port       int    `json:"port,omitempty"`
	StatusCode int    `json:"status_code,omitempty"`
}

type Mitigation struct {
	TitleID string   `json:"title_id"`
	StepsID []string `json:"steps_id"`
}

type Finding struct {
	Plugin      string      `json:"plugin"`
	Level       Severity    `json:"level"`
	Title       string      `json:"title"`
	Description string      `json:"description"`
	Evidence    string      `json:"evidence,omitempty"`
	Resource    Resource    `json:"resource"`
	Target      TargetRef   `json:"target"`
	Mitigation  *Mitigation `json:"mitigation,omitempty"`
	Tags        []string    `json:"tags,omitempty"`
}

type Emitter func(Finding)

type Deps struct {
	HTTP         *http.Client
	AllowPrivate bool
}

type Manifest struct {
	Name        string
	Version     string
	Description string
	RiskLevel   string
}

type AuthorizationGrant struct {
	Target       string   `json:"target"`
	Port         int      `json:"port"`
	Scheme       string   `json:"scheme"`
	SSHTarget    string   `json:"ssh_target"`
	Plugins      []string `json:"plugins"`
	AllowPrivate bool     `json:"allow_private"`
	Expiry       int64    `json:"expiry"`
	Nonce        string   `json:"nonce"`
	ApprovalRef  string   `json:"approval_ref"`
}

type Plugin interface {
	Manifest() Manifest
	Init(ctx context.Context, deps Deps) error
	Run(ctx context.Context, target Target, emit Emitter) error
}
