// Package view turns records and reports into lines for people.
package view

import (
	"encoding/json"
	"fmt"
	"strings"

	"github.com/jagp/omnilog/internal/ledger"
)

func str(v any) string {
	switch t := v.(type) {
	case nil:
		return ""
	case string:
		return t
	case map[string]any:
		if h, ok := t["$object"].(string); ok {
			return fmt.Sprintf("(%v bytes, stored as %.12s)", t["bytes"], h)
		}
	}
	b, _ := json.Marshal(v)
	return string(b)
}

// What is the action itself: the true command, path, pattern or address.
func What(r *ledger.Record) string {
	in, _ := r.Input.(map[string]any)
	for _, k := range []string{"command", "file_path", "notebook_path", "pattern", "url", "query", "skill", "description"} {
		if s := str(in[k]); s != "" {
			return s
		}
	}
	if len(in) > 0 {
		return str(r.Input)
	}
	return ""
}

// Clean makes text safe to print: control characters could clear the screen or hide lines,
// and direction marks could show a command in another order than it has.
func Clean(s string) string {
	return strings.Map(func(c rune) rune {
		switch {
		case c == '\n' || c == '\t':
			return c
		case c < 0x20, c >= 0x7f && c < 0xa0, c >= 0x200b && c <= 0x200f, c >= 0x2028 && c <= 0x202e, c >= 0x2060 && c <= 0x2069, c == 0xfeff:
			return '\ufffd'
		}
		return c
	}, s)
}

func oneLine(s string) string { return strings.Join(strings.Fields(s), " ") }

// Line is one record as text.
func Line(r *ledger.Record) string { return Clean(oneLineKeep(line(r))) }

func oneLineKeep(s string) string { return strings.NewReplacer("\n", " ", "\t", " ").Replace(s) }

func line(r *ledger.Record) string {
	at := r.TS
	if len(at) >= 19 {
		at = at[:10] + " " + at[11:19]
	}
	who := r.Agent
	if len(who) > 8 {
		who = who[:8]
	}
	if r.AgentType != "" {
		who += " (" + r.AgentType + ")"
	}
	head := fmt.Sprintf("%s  %-5d %.8s  %-6s", at, r.Seq, r.Session, who)
	var files []string
	for _, f := range r.Files {
		mark := "~"
		if f.Before == "" {
			mark = "+"
		} else if f.After == "" {
			mark = "-"
		}
		files = append(files, mark+f.Path)
	}
	changed := ""
	if len(files) > 0 {
		if len(files) > 6 {
			files = append(files[:6], fmt.Sprintf("and %d more", len(files)-6))
		}
		changed = "  [" + strings.Join(files, " ") + "]"
	}
	switch r.Event {
	case "call.start":
		return head + " " + r.Tool + "  " + oneLine(What(r))
	case "call.end":
		s := " done"
		if r.OK != nil && !*r.OK {
			s = " FAILED"
			if m, ok := r.Result.(map[string]any); ok {
				e := oneLine(str(m["error"]))
				if len(e) > 160 {
					e = e[:160] + "..."
				}
				s += ": " + e
			}
		}
		return head + "   " + r.Tool + s + fmt.Sprintf(" (%d ms)", r.MS) + changed
	case "change":
		return head + " changed by " + str(r.Info["by"]) + changed
	case "late":
		return head + " " + r.Tool + "  " + oneLine(What(r)) + "  (" + str(r.Info["event"]) + ", recorded late: " + str(r.Info["why"]) + ")"
	case "response":
		s := fmt.Sprintf("%s response, %v call(s)", head, r.Info["calls"])
		if c := r.Info["output_tokens"]; c != nil {
			s += fmt.Sprintf(", %v tokens", c)
		}
		if u := r.Info["unrecorded"]; u != nil {
			s += "  CALLS MISSING FROM THE LOG: " + str(u)
		}
		return s
	}
	s := head + " " + r.Event
	if r.Broke != nil {
		s += "  " + r.Broke.Why
	}
	if w := str(r.Info["why"]); w != "" {
		s += "  " + w
	}
	return s
}

// Report says in words what verify found. own: the log was written on this machine.
func Report(rep *ledger.Report, own bool) string { return Clean(report(rep, own)) }

func report(rep *ledger.Report, own bool) string {
	var b strings.Builder
	if rep.OK() {
		fmt.Fprintf(&b, "INTACT  %d records, last is %d, %s\n", rep.Records, rep.Last.Seq, rep.Last.Hash)
	} else {
		fmt.Fprintf(&b, "ALTERED  %d problem(s) in %d records\n", len(rep.Problems), rep.Records)
		for i, p := range rep.Problems {
			if i == 40 {
				fmt.Fprintf(&b, "  ... and %d more\n", len(rep.Problems)-i)
				break
			}
			if p.Line > 0 {
				fmt.Fprintf(&b, "  line %d: %s\n", p.Line, p.Text)
			} else {
				fmt.Fprintf(&b, "  %s\n", p.Text)
			}
		}
	}
	switch {
	case rep.Unconfirmed != "":
		fmt.Fprintf(&b, "NOT CONFIRMED  An outside place is set, but %s.\n", rep.Unconfirmed)
	case rep.Anchored >= 0:
		fmt.Fprintf(&b, "Confirmed by an outside fingerprint up to record %d", rep.Anchored)
		if d := rep.Last.Seq - rep.Anchored; d > 0 {
			fmt.Fprintf(&b, "; the %d after it rest on this machine's key", d)
		}
		b.WriteString(".\n")
	case own:
		b.WriteString("Checked against this machine's key and its own note of the end. No outside fingerprint: someone using this account could still have rewritten all of it.\n")
	default:
		b.WriteString("Checked against the key named in the log itself. Without an outside fingerprint or a key you trust (--pub), a complete forgery would pass, and so would records cut from the end.\n")
	}
	for _, n := range rep.Notes {
		fmt.Fprintf(&b, "Note: %s\n", n)
	}
	return b.String()
}
