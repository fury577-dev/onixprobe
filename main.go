package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"sort"
	"strings"
	"text/tabwriter"
	"time"
)

type ProfileReport struct {
	Profile     Profile          `json:"profile"`
	Image       string           `json:"image"`
	Results     []ScenarioResult `json:"results"`
	Passed      int              `json:"passed"`
	Failed      int              `json:"failed"`
	Vulnerable  int              `json:"vulnerable"`
	NotRepro    int              `json:"not_reproduced"`
	Controls    int              `json:"controls"`
	CtrlFailed  int              `json:"control_failures"`
	AdapterLogs string           `json:"adapter_logs,omitempty"`
}

type ABReport struct {
	FixedImage    string        `json:"fixed_image"`
	BaselineImage string        `json:"baseline_image"`
	Fixed         ProfileReport `json:"fixed"`
	Baseline      ProfileReport `json:"baseline"`
}

func main() {
	fixedImage := flag.String("fixed-image", "fidedocker/onix-adapter:1.9.5", "adapter image expected to enforce the tested security controls")
	baselineImage := flag.String("baseline-image", "fidedocker/onix-adapter:1.9.4", "adapter image used for differential/vulnerability reproduction")
	only := flag.String("only", "", "comma-separated scenario IDs to run")
	list := flag.Bool("list", false, "list scenarios and exit")
	jsonOut := flag.Bool("json", false, "emit machine-readable JSON")
	keep := flag.Bool("keep", false, "keep temporary config dirs and adapter containers")
	verbose := flag.Bool("verbose", false, "print adapter logs even when tests pass")
	flag.Parse()

	all := allScenarios()
	if *list {
		printScenarioList(all)
		return
	}
	selected, err := selectScenarios(all, *only)
	if err != nil {
		fatal(err)
	}
	if err := checkDocker(); err != nil {
		fatal(err)
	}

	fmt.Fprintf(os.Stderr, "onixprobe: fixed=%s baseline=%s scenarios=%d\n", *fixedImage, *baselineImage, len(selected))
	fmt.Fprintf(os.Stderr, "onixprobe: starting fixed sandbox...\n")
	fixedReport, err := runProfile(ProfileFixed, *fixedImage, selected, *keep, *verbose)
	if err != nil {
		fatal(fmt.Errorf("fixed image: %w", err))
	}
	fmt.Fprintf(os.Stderr, "onixprobe: starting baseline sandbox...\n")
	baselineReport, err := runProfile(ProfileBaseline, *baselineImage, selected, *keep, *verbose)
	if err != nil {
		fatal(fmt.Errorf("baseline image: %w", err))
	}

	report := ABReport{
		FixedImage:    *fixedImage,
		BaselineImage: *baselineImage,
		Fixed:         fixedReport,
		Baseline:      baselineReport,
	}

	if *jsonOut {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(report); err != nil {
			fatal(err)
		}
	} else {
		printHumanReport(report)
	}

	if report.Fixed.Failed > 0 || report.Fixed.CtrlFailed > 0 || report.Baseline.CtrlFailed > 0 {
		os.Exit(2)
	}
}

func fatal(err error) {
	fmt.Fprintf(os.Stderr, "onixprobe: error: %v\n", err)
	os.Exit(1)
}

func selectScenarios(all []Scenario, only string) ([]Scenario, error) {
	if strings.TrimSpace(only) == "" {
		return all, nil
	}
	want := map[string]bool{}
	for _, id := range strings.Split(only, ",") {
		id = strings.TrimSpace(id)
		if id == "" {
			continue
		}
		want[id] = true
	}
	known := map[string]bool{}
	var out []Scenario
	for _, sc := range all {
		known[sc.ID] = true
		if want[sc.ID] {
			out = append(out, sc)
		}
	}
	var unknown []string
	for id := range want {
		if !known[id] {
			unknown = append(unknown, id)
		}
	}
	if len(unknown) > 0 {
		sort.Strings(unknown)
		return nil, fmt.Errorf("unknown scenario id(s): %s", strings.Join(unknown, ", "))
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("no scenarios selected")
	}
	return out, nil
}

func printScenarioList(all []Scenario) {
	w := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
	fmt.Fprintln(w, "ID\tTYPE\tREFERENCE\tTITLE")
	for _, sc := range all {
		kind := "differential"
		if sc.Control {
			kind = "control"
		}
		fmt.Fprintf(w, "%s\t%s\t%s\t%s\n", sc.ID, kind, sc.Reference, sc.Title)
	}
	_ = w.Flush()
}

func runProfile(profile Profile, image string, scenarios []Scenario, keep, verbose bool) (ProfileReport, error) {
	rep := ProfileReport{
		Profile: profile,
		Image:   image,
	}
	sb, err := NewSandbox(profile, image, keep)
	if err != nil {
		return rep, err
	}
	defer sb.Close()

	for _, sc := range scenarios {
		start := time.Now()
		obs := runScenarioSafe(sc, sb)
		res := evaluateScenario(sc, profile, image, obs)
		res.ElapsedMs = time.Since(start).Milliseconds()
		rep.Results = append(rep.Results, res)

		switch res.Status {
		case "PASS":
			rep.Passed++
		case "FAIL":
			rep.Failed++
		case "VULNERABLE":
			rep.Vulnerable++
		case "NOT_REPRODUCED":
			rep.NotRepro++
		}
		if sc.Control {
			rep.Controls++
			if res.Status == "FAIL" {
				rep.CtrlFailed++
			}
		}
		fmt.Fprintf(os.Stderr, "onixprobe: [%s] %-34s %s (%s)\n", profile, sc.ID, res.Status, obs.Summary())
	}

	if verbose || rep.Failed > 0 || rep.CtrlFailed > 0 {
		rep.AdapterLogs = tailText(sb.Logs(), 8000)
	}
	return rep, nil
}

func runScenarioSafe(sc Scenario, sb *Sandbox) (obs Observation) {
	defer func() {
		if r := recover(); r != nil {
			obs = Observation{
				TransportError: fmt.Sprintf("scenario panic: %v", r),
				AdapterAlive:   sb.healthy(),
			}
		}
	}()
	return sc.Run(sb)
}

func evaluateScenario(sc Scenario, profile Profile, image string, obs Observation) ScenarioResult {
	res := ScenarioResult{
		ID:          sc.ID,
		Title:       sc.Title,
		Reference:   sc.Reference,
		Control:     sc.Control,
		Profile:     profile,
		Image:       image,
		Observation: obs,
	}

	if profile == ProfileFixed {
		if sc.Protected(obs) {
			res.Status = "PASS"
		} else {
			res.Status = "FAIL"
			res.Note = "expected protected behavior was not observed"
		}
		return res
	}

	if sc.Control {
		if sc.Protected(obs) {
			res.Status = "PASS"
		} else {
			res.Status = "FAIL"
			res.Note = "baseline control failed; fixture or adapter baseline behavior is unexpected"
		}
		return res
	}

	if sc.Exposed != nil && sc.Exposed(obs) {
		res.Status = "VULNERABLE"
	} else {
		res.Status = "NOT_REPRODUCED"
		res.Note = "expected differential exposure was not observed on the baseline image"
	}
	return res
}

func printHumanReport(report ABReport) {
	fmt.Printf("onixprobe — Beckn/ONIX adapter security conformance A/B\n\n")
	fmt.Printf("fixed image:    %s\n", report.FixedImage)
	fmt.Printf("baseline image: %s\n\n", report.BaselineImage)

	fixedByID := map[string]ScenarioResult{}
	for _, r := range report.Fixed.Results {
		fixedByID[r.ID] = r
	}

	w := tabwriter.NewWriter(os.Stdout, 0, 4, 2, ' ', 0)
	fmt.Fprintln(w, "SCENARIO\tFIXED\tBASELINE\tFIXED OBS\tBASELINE OBS")
	for _, br := range report.Baseline.Results {
		fr := fixedByID[br.ID]
		fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\n",
			br.ID, fr.Status, br.Status, fr.Observation.Summary(), br.Observation.Summary())
	}
	_ = w.Flush()

	fmt.Printf("\nSummary\n")
	fmt.Printf("  fixed conformance:       %d/%d passed", report.Fixed.Passed, len(report.Fixed.Results))
	if report.Fixed.Failed > 0 {
		fmt.Printf(" (%d failed)", report.Fixed.Failed)
	}
	fmt.Println()
	fmt.Printf("  baseline controls:       %d/%d passed", report.Baseline.Passed, report.Baseline.Controls)
	if report.Baseline.CtrlFailed > 0 {
		fmt.Printf(" (%d failed)", report.Baseline.CtrlFailed)
	}
	fmt.Println()
	differential := len(report.Baseline.Results) - report.Baseline.Controls
	fmt.Printf("  baseline differentials:  %d/%d reproduced\n", report.Baseline.Vulnerable, differential)
	if report.Baseline.NotRepro > 0 {
		fmt.Printf("  baseline not reproduced: %d (see table; expected after further hardening or fixture drift)\n", report.Baseline.NotRepro)
	}

	if report.Fixed.Failed > 0 || report.Fixed.CtrlFailed > 0 || report.Baseline.CtrlFailed > 0 {
		fmt.Printf("\nFailures\n")
		for _, r := range report.Fixed.Results {
			if r.Status == "FAIL" {
				fmt.Printf("  fixed  %-34s %s\n", r.ID, r.Note)
			}
		}
		for _, r := range report.Baseline.Results {
			if r.Status == "FAIL" {
				fmt.Printf("  base   %-34s %s\n", r.ID, r.Note)
			}
		}
	}
	if report.Fixed.AdapterLogs != "" {
		fmt.Printf("\n--- adapter logs: fixed ---\n%s\n", report.Fixed.AdapterLogs)
	}
	if report.Baseline.AdapterLogs != "" {
		fmt.Printf("\n--- adapter logs: baseline ---\n%s\n", report.Baseline.AdapterLogs)
	}
}
