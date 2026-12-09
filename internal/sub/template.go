package sub

import (
	"fmt"
	"strings"
)

// Clash subscription templates (v0.3, ADR-033): a declarative template
// in Mihomo proxy-group syntax. New nodes sync automatically — the
// template never lists node names itself, it only marks where they go.

const (
	// proxyNodesPlaceholder expands to the YAML flow list of node
	// names, e.g. [node-a, node-b] (empty nodes render as []).
	proxyNodesPlaceholder = "__PROXY_NODES__"
	// proxyProvidersPlaceholder expands to [] — Qiming has no
	// proxy-provider concept, so it always expands empty.
	proxyProvidersPlaceholder = "__PROXY_PROVIDERS__"
	// MaxTemplateSize is the largest template content accepted
	// (ValidateTemplateContent): 200KB is far above any hand-written
	// template and bounds what one row can hold.
	MaxTemplateSize = 200 * 1024
)

// ValidateTemplateContent checks a template before it is stored
// (create / PATCH): blank content, oversize content, and content
// with none of the three anchors a Clash template needs (a top-level
// proxies: key, a proxy-groups: key, or the __PROXY_NODES__
// placeholder) are all rejected. The anchor check is deliberately
// loose — a template that only carries rules and no node reference
// would render a subscription with no nodes at all, which is never
// what the admin meant.
func ValidateTemplateContent(content string) error {
	if strings.TrimSpace(content) == "" {
		return fmt.Errorf("模板内容不能为空")
	}
	if len(content) > MaxTemplateSize {
		return fmt.Errorf("模板内容不能超过 200KB")
	}
	if !strings.Contains(content, "proxies:") &&
		!strings.Contains(content, "proxy-groups:") &&
		!strings.Contains(content, proxyNodesPlaceholder) {
		return fmt.Errorf("模板必须包含 proxies:、proxy-groups: 或 __PROXY_NODES__ 之一")
	}
	return nil
}

// RenderClashTemplated renders nodes through a Clash template.
// Expansion semantics (ADR-033):
//
//   - __PROXY_NODES__ is replaced wherever it appears with the YAML
//     flow list of node names, e.g. [node-a, node-b]; names are
//     escaped with yamlQuote, and zero nodes render as [].
//   - __PROXY_PROVIDERS__ is replaced with [] (Qiming has no
//     proxy-provider concept).
//   - Node definitions: when the template has a top-level `proxies:`
//     line whose value is null/empty, that line is replaced by
//     `proxies:` followed by the appendClashProxy rendering of every
//     node (the same renderer RenderClash uses — never a second
//     copy); when the template has no `proxies:` key at all,
//     `proxies:` plus the node entries are prepended; when the
//     template already carries inline proxy entries, the proxies
//     section is left untouched and only the placeholders expand.
//
// A blank template or a node that fails validation returns an error;
// the caller must not silently fall back to the built-in renderer
// (ADR-033 §4) — a failed template must be visible, not hidden.
func RenderClashTemplated(nodes []Node, templateContent string) (string, error) {
	if strings.TrimSpace(templateContent) == "" {
		return "", fmt.Errorf("sub: 模板内容不能为空")
	}
	// Render the node entries once, with the same validation
	// RenderClash applies — an illegal node fails the whole render.
	var entries strings.Builder
	for _, n := range nodes {
		if err := n.Validate(); err != nil {
			return "", err
		}
		appendClashProxy(&entries, n)
	}
	nodeEntries := strings.TrimRight(entries.String(), "\n")

	// Placeholder expansion first: the flow list lands wherever the
	// template references the nodes (proxy-group proxies lists).
	var names []string
	for _, n := range nodes {
		names = append(names, yamlQuote(n.Name))
	}
	flow := "[" + strings.Join(names, ", ") + "]"
	out := strings.ReplaceAll(templateContent, proxyProvidersPlaceholder, "[]")
	out = strings.ReplaceAll(out, proxyNodesPlaceholder, flow)

	// Node-definition injection: only a top-level (column 0)
	// proxies: line counts — indented proxies: lines inside a
	// proxy-group are group members, not the definition section.
	lines := strings.Split(out, "\n")
	for i, line := range lines {
		if !strings.HasPrefix(line, "proxies:") {
			continue
		}
		value := strings.TrimSpace(strings.TrimPrefix(line, "proxies:"))
		// Strip a trailing comment before judging the value:
		// "proxies: null # nodes go here" is still null.
		if idx := strings.Index(value, "#"); idx >= 0 {
			value = strings.TrimSpace(value[:idx])
		}
		if value != "" && value != "null" && value != "~" {
			// Inline value (e.g. a flow list): the template
			// already defines its proxies — leave it alone.
			return out, nil
		}
		// Empty / null value: if the next non-blank line is an
		// indented list item, the template already carries inline
		// proxy entries — leave them alone.
		for _, next := range lines[i+1:] {
			if strings.TrimSpace(next) == "" {
				continue
			}
			if strings.HasPrefix(next, " ") || strings.HasPrefix(next, "\t") {
				return out, nil
			}
			break
		}
		// Replace the `proxies: null` line with the definition
		// section. Zero nodes keep a bare `proxies:` header (the
		// same shape RenderClash produces for an empty list).
		injected := "proxies:"
		if nodeEntries != "" {
			injected += "\n" + nodeEntries
		}
		lines[i] = injected
		return strings.Join(lines, "\n"), nil
	}
	// No proxies: key at all: prepend the definition section.
	prepended := "proxies:"
	if nodeEntries != "" {
		prepended += "\n" + nodeEntries
	}
	return prepended + "\n" + out, nil
}
