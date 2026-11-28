// Package report renders findings as text, JSON or SARIF 2.1.0.
package report

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"sort"
	"strings"

	"github.com/Breaktroughf1/peerward/internal/audit"
)

// Formats lists the supported output formats.
var Formats = []string{"text", "json", "sarif"}

// Options controls rendering.
type Options struct {
	Format  string
	Version string
	// URLArtifact replaces URL sources in SARIF locations (code scanning can
	// only show repository files); typically the lockfile path.
	URLArtifact string
	Color       bool
}

// Write renders findings to w.
func Write(w io.Writer, findings []audit.Finding, o Options) error {
	switch o.Format {
	case "", "text":
		return writeText(w, findings, o)
	case "json":
		return writeJSON(w, findings)
	case "sarif":
		return writeSARIF(w, findings, o)
	default:
		return fmt.Errorf("unknown format %q (want %s)", o.Format, strings.Join(Formats, ", "))
	}
}

var colors = map[audit.Severity]string{
	audit.Critical: "\x1b[1;31m", audit.High: "\x1b[31m", audit.Medium: "\x1b[33m",
	audit.Low: "\x1b[36m", audit.Info: "\x1b[2m",
}

func writeText(w io.Writer, findings []audit.Finding, o Options) error {
	if len(findings) == 0 {
		_, err := fmt.Fprintln(w, "peerward: no findings")
		return err
	}
	bySource := map[string][]audit.Finding{}
	var sources []string
	for _, f := range findings {
		if _, ok := bySource[f.Source]; !ok {
			sources = append(sources, f.Source)
		}
		bySource[f.Source] = append(bySource[f.Source], f)
	}
	sort.Strings(sources)
	counts := map[audit.Severity]int{}
	for _, s := range sources {
		fmt.Fprintln(w, s)
		for _, f := range bySource[s] {
			counts[f.Severity]++
			lvl := strings.ToUpper(f.Severity.String())
			if o.Color {
				lvl = colors[f.Severity] + lvl + "\x1b[0m"
			}
			name := audit.Rules[f.RuleID].Name
			loc := ""
			if f.Path != "" {
				loc = "  " + f.Path
			}
			fmt.Fprintf(w, "  %-8s %s %s%s\n           %s\n", lvl, f.RuleID, name, loc, f.Message)
		}
	}
	var parts []string
	for s := audit.Critical; s >= audit.Info; s-- {
		if counts[s] > 0 {
			parts = append(parts, fmt.Sprintf("%d %s", counts[s], s))
		}
	}
	_, err := fmt.Fprintf(w, "\n%d finding(s): %s\n", len(findings), strings.Join(parts, ", "))
	return err
}

func writeJSON(w io.Writer, findings []audit.Finding) error {
	if findings == nil {
		findings = []audit.Finding{}
	}
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(struct {
		Findings []audit.Finding `json:"findings"`
	}{findings})
}

type sarifLog struct {
	Schema  string     `json:"$schema"`
	Version string     `json:"version"`
	Runs    []sarifRun `json:"runs"`
}

type sarifRun struct {
	Tool    sarifTool     `json:"tool"`
	Results []sarifResult `json:"results"`
}

type sarifTool struct {
	Driver sarifDriver `json:"driver"`
}

type sarifDriver struct {
	Name           string      `json:"name"`
	InformationURI string      `json:"informationUri"`
	Version        string      `json:"version,omitempty"`
	Rules          []sarifRule `json:"rules"`
}

type sarifText struct {
	Text string `json:"text"`
}

type sarifRule struct {
	ID               string         `json:"id"`
	Name             string         `json:"name"`
	ShortDescription sarifText      `json:"shortDescription"`
	FullDescription  sarifText      `json:"fullDescription"`
	Help             sarifText      `json:"help"`
	DefaultConfig    map[string]any `json:"defaultConfiguration"`
	Properties       map[string]any `json:"properties"`
}

type sarifResult struct {
	RuleID              string            `json:"ruleId"`
	RuleIndex           int               `json:"ruleIndex"`
	Level               string            `json:"level"`
	Message             sarifText         `json:"message"`
	Locations           []sarifLocation   `json:"locations"`
	PartialFingerprints map[string]string `json:"partialFingerprints"`
}

type sarifLocation struct {
	PhysicalLocation struct {
		ArtifactLocation struct {
			URI string `json:"uri"`
		} `json:"artifactLocation"`
		Region struct {
			StartLine int `json:"startLine"`
		} `json:"region"`
	} `json:"physicalLocation"`
}

func level(s audit.Severity) string {
	switch {
	case s >= audit.High:
		return "error"
	case s == audit.Medium:
		return "warning"
	default:
		return "note"
	}
}

func securitySeverity(s audit.Severity) string {
	return map[audit.Severity]string{audit.Critical: "9.5", audit.High: "8.0", audit.Medium: "5.5",
		audit.Low: "3.0", audit.Info: "0.0"}[s]
}

func writeSARIF(w io.Writer, findings []audit.Finding, o Options) error {
	ids := make([]string, 0, len(audit.Rules))
	for id := range audit.Rules {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	index := map[string]int{}
	rules := make([]sarifRule, 0, len(ids))
	for i, id := range ids {
		r := audit.Rules[id]
		index[id] = i
		rules = append(rules, sarifRule{
			ID: r.ID, Name: r.Name,
			ShortDescription: sarifText{r.Short}, FullDescription: sarifText{r.Help},
			Help:          sarifText{r.Help},
			DefaultConfig: map[string]any{"level": level(r.Severity)},
			Properties: map[string]any{"security-severity": securitySeverity(r.Severity),
				"tags": []string{"security", "a2a", "supply-chain"}},
		})
	}
	results := make([]sarifResult, 0, len(findings))
	for _, f := range findings {
		uri := f.Source
		msg := f.Message
		if strings.Contains(uri, "://") {
			msg = f.Source + ": " + msg
			if o.URLArtifact != "" {
				uri = o.URLArtifact
			}
		}
		if f.Path != "" {
			msg += " (at " + f.Path + ")"
		}
		var loc sarifLocation
		loc.PhysicalLocation.ArtifactLocation.URI = uri
		loc.PhysicalLocation.Region.StartLine = 1
		fp := sha256.Sum256([]byte(f.RuleID + "\x00" + f.Source + "\x00" + f.Path + "\x00" + f.Message))
		results = append(results, sarifResult{
			RuleID: f.RuleID, RuleIndex: index[f.RuleID], Level: level(f.Severity),
			Message: sarifText{msg}, Locations: []sarifLocation{loc},
			PartialFingerprints: map[string]string{"peerward/v1": hex.EncodeToString(fp[:16])},
		})
	}
	log := sarifLog{
		Schema:  "https://json.schemastore.org/sarif-2.1.0.json",
		Version: "2.1.0",
		Runs: []sarifRun{{
			Tool: sarifTool{Driver: sarifDriver{Name: "peerward",
				InformationURI: "https://github.com/Breaktroughf1/peerward", Version: o.Version, Rules: rules}},
			Results: results,
		}},
	}
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	return enc.Encode(log)
}
