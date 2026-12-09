package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"regexp"
	"runtime"
	"runtime/debug"
	"strings"
	"syscall"
	"time"

	"github.com/UnitVectorY-Labs/domobs/internal/certanalysis"
	"github.com/UnitVectorY-Labs/domobs/internal/certbundle"
	"github.com/UnitVectorY-Labs/domobs/internal/output"
	"github.com/UnitVectorY-Labs/domobs/internal/pqcanalysis"
	"github.com/UnitVectorY-Labs/domobs/internal/target"
	"github.com/UnitVectorY-Labs/domobs/internal/tlsanalysis"
	"github.com/UnitVectorY-Labs/domobs/internal/tlsprobe"
)

const (
	exitOK      = 0
	exitRuntime = 1
	exitUsage   = 2
)

// Version is set by the build system to the release version.
var Version = "dev"

var semverRe = regexp.MustCompile(`^\d+\.\d+\.\d+`)

func normalizedVersion(version string) string {
	if semverRe.MatchString(version) && !strings.HasPrefix(version, "v") {
		return "v" + version
	}
	return version
}

func resolveVersion() string {
	v := Version
	if v == "dev" || v == "" {
		if bi, ok := debug.ReadBuildInfo(); ok {
			if bi.Main.Version != "" && bi.Main.Version != "(devel)" {
				v = bi.Main.Version
			}
		}
	}
	if v == "" {
		v = "dev"
	}
	return v
}

func versionString(version string) string {
	return fmt.Sprintf("domobs version %s (%s, %s/%s)", normalizedVersion(version), runtime.Version(), runtime.GOOS, runtime.GOARCH)
}

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		printRootUsage(stderr)
		return exitUsage
	}

	switch args[0] {
	case "-h", "--help", "help":
		if len(args) > 1 {
			switch args[1] {
			case "tls":
				printTLSUsage(stdout)
				return exitOK
			case "cert":
				printCertUsage(stdout)
				return exitOK
			case "pqc":
				printPQCUsage(stdout)
				return exitOK
			default:
				fmt.Fprintf(stderr, "domobs: unknown command %q\n\n", args[1])
				printRootUsage(stderr)
				return exitUsage
			}
		}
		printRootUsage(stdout)
		return exitOK
	case "-v", "--version", "version":
		fmt.Fprintln(stdout, versionString(resolveVersion()))
		return exitOK
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	switch args[0] {
	case "tls":
		return runTLS(ctx, args[1:], stdout, stderr)
	case "cert":
		return runCert(ctx, args[1:], stdout, stderr)
	case "pqc":
		return runPQC(ctx, args[1:], stdout, stderr)
	default:
		fmt.Fprintf(stderr, "domobs: unknown command %q\n\n", args[0])
		printRootUsage(stderr)
		return exitUsage
	}
}

func printRootUsage(w io.Writer) {
	fmt.Fprintln(w, "Usage: domobs <command> [flags] <domain-or-url>")
	fmt.Fprintln(w)
	fmt.Fprintln(w, "Observe TLS configurations, X.509 certificate chains, and post-quantum")
	fmt.Fprintln(w, "cryptography / CNSA 2.0 readiness for remote endpoints.")
	fmt.Fprintln(w)
	fmt.Fprintln(w, "Commands:")
	fmt.Fprintln(w, "  tls       Probe TLS versions, key exchange groups, and cipher suites")
	fmt.Fprintln(w, "  cert      Inspect presented and reconstructed X.509 certificate chains")
	fmt.Fprintln(w, "  pqc       Assess post-quantum cryptography and CNSA 2.0 readiness")
	fmt.Fprintln(w, "  version   Print build version information")
	fmt.Fprintln(w, "  help      Show help for domobs or a subcommand")
	fmt.Fprintln(w)
	fmt.Fprintln(w, "Global Flags:")
	fmt.Fprintln(w, "  -h, --help      Show help")
	fmt.Fprintln(w, "  -v, --version   Print version and exit")
	fmt.Fprintln(w)
	fmt.Fprintln(w, "Run 'domobs <command> --help' for command-specific flags.")
}

func printTLSUsage(w io.Writer) {
	fmt.Fprintln(w, "Usage: domobs tls [flags] <domain-or-url>")
	fmt.Fprintln(w)
	fmt.Fprintln(w, "Probe TLS protocol versions, key exchange groups (classical and post-quantum),")
	fmt.Fprintln(w, "cipher suites, and certificate cryptographic summaries.")
	fmt.Fprintln(w)
	fmt.Fprintln(w, "Flags:")
	fmt.Fprintln(w, "  --json               Output structured JSON")
	fmt.Fprintln(w, "  --no-color           Disable ANSI color output (also honors NO_COLOR)")
	fmt.Fprintln(w, "  --timeout duration   Per-connection timeout (default 10s)")
}

func printCertUsage(w io.Writer) {
	fmt.Fprintln(w, "Usage: domobs cert [flags] <domain-or-url>")
	fmt.Fprintln(w)
	fmt.Fprintln(w, "Inspect the server-presented X.509 certificate chain, reconstruct trust paths")
	fmt.Fprintln(w, "against Mozilla CCADB and system root stores, and evaluate chain findings.")
	fmt.Fprintln(w)
	fmt.Fprintln(w, "Flags:")
	fmt.Fprintln(w, "  --json               Output structured JSON")
	fmt.Fprintln(w, "  --no-color           Disable ANSI color output (also honors NO_COLOR)")
	fmt.Fprintln(w, "  --timeout duration   Network timeout (default 10s)")
	fmt.Fprintln(w, "  --pem                Include PEM-encoded certificates in output")
	fmt.Fprintln(w, "  --offline            Use cached CA bundles only; disable bundle downloads and AIA")
	fmt.Fprintln(w, "  --refresh-bundles    Force refresh of cached Mozilla CCADB bundles")
	fmt.Fprintln(w, "  --cache-dir string   Override directory for cached CA bundles")
	fmt.Fprintln(w, "  --no-aia             Disable Authority Information Access (AIA) issuer fetching")
}

func printPQCUsage(w io.Writer) {
	fmt.Fprintln(w, "Usage: domobs pqc [flags] <domain-or-url>")
	fmt.Fprintln(w)
	fmt.Fprintln(w, "Assess post-quantum cryptography readiness and observable NSA CNSA 2.0")
	fmt.Fprintln(w, "technical criteria across TLS key exchange, authentication, and X.509 chains.")
	fmt.Fprintln(w)
	fmt.Fprintln(w, "Flags:")
	fmt.Fprintln(w, "  --json               Output structured JSON")
	fmt.Fprintln(w, "  --no-color           Disable ANSI color output (also honors NO_COLOR)")
	fmt.Fprintln(w, "  --timeout duration   Network timeout (default 10s)")
	fmt.Fprintln(w, "  --offline            Use cached CA bundles only; disable bundle downloads and AIA")
	fmt.Fprintln(w, "  --refresh-bundles    Force refresh of cached Mozilla CCADB bundles")
	fmt.Fprintln(w, "  --cache-dir string   Override directory for cached CA bundles")
	fmt.Fprintln(w, "  --no-aia             Disable Authority Information Access (AIA) issuer fetching")
}

// reorderArgs moves flags (and their values) before positional arguments so that
// Go's flag.FlagSet accepts flags placed either before or after the target argument
// (for example: "domobs pqc example.com --json").
func reorderArgs(args []string, valueFlags map[string]bool) []string {
	var flagsOut []string
	var posOut []string

	for i := 0; i < len(args); i++ {
		arg := args[i]
		if arg == "--" {
			posOut = append(posOut, args[i:]...)
			break
		}
		if strings.HasPrefix(arg, "-") && arg != "-" {
			flagsOut = append(flagsOut, arg)
			if !strings.Contains(arg, "=") {
				name := strings.TrimLeft(arg, "-")
				if valueFlags[name] && i+1 < len(args) {
					i++
					flagsOut = append(flagsOut, args[i])
				}
			}
			continue
		}
		posOut = append(posOut, arg)
	}

	return append(flagsOut, posOut...)
}

func parseTargetArg(positional []string, stderr io.Writer, usageFn func(io.Writer)) (*target.Target, int) {
	if len(positional) == 0 {
		fmt.Fprintln(stderr, "domobs: missing required <domain-or-url> argument")
		fmt.Fprintln(stderr)
		usageFn(stderr)
		return nil, exitUsage
	}
	if len(positional) > 1 {
		fmt.Fprintf(stderr, "domobs: unexpected extra argument(s): %s\n\n", strings.Join(positional[1:], " "))
		usageFn(stderr)
		return nil, exitUsage
	}

	tgt, err := target.Parse(positional[0], target.DefaultTLSPort)
	if err != nil {
		fmt.Fprintf(stderr, "domobs: invalid target %q: %v\n", positional[0], err)
		return nil, exitUsage
	}
	return tgt, exitOK
}

func runTLS(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("tls", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() { printTLSUsage(stderr) }

	jsonOut := fs.Bool("json", false, "Output structured JSON")
	noColor := fs.Bool("no-color", false, "Disable ANSI color output")
	timeout := fs.Duration("timeout", tlsprobe.DefaultTimeout, "Per-connection timeout")

	reordered := reorderArgs(args, map[string]bool{"timeout": true})
	if err := fs.Parse(reordered); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return exitOK
		}
		return exitUsage
	}
	if *timeout <= 0 {
		fmt.Fprintln(stderr, "domobs: --timeout must be greater than 0")
		return exitUsage
	}

	tgt, code := parseTargetArg(fs.Args(), stderr, printTLSUsage)
	if code != exitOK {
		return code
	}

	opts := tlsprobe.DefaultOptions()
	opts.Timeout = *timeout

	res, err := tlsprobe.Probe(ctx, tgt, opts)
	if err != nil {
		fmt.Fprintf(stderr, "domobs: %v\n", err)
		return exitRuntime
	}

	report := tlsanalysis.Analyze(res)
	if *jsonOut {
		if err := output.WriteTLSJSON(stdout, report); err != nil {
			fmt.Fprintf(stderr, "domobs: failed to write JSON output: %v\n", err)
			return exitRuntime
		}
		return exitOK
	}

	useColor := !*noColor && output.ShouldColorWriter(stdout)
	if err := output.FormatTLS(stdout, report, output.Options{Color: useColor}); err != nil {
		fmt.Fprintf(stderr, "domobs: failed to write output: %v\n", err)
		return exitRuntime
	}
	return exitOK
}

func runCert(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("cert", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() { printCertUsage(stderr) }

	jsonOut := fs.Bool("json", false, "Output structured JSON")
	noColor := fs.Bool("no-color", false, "Disable ANSI color output")
	timeout := fs.Duration("timeout", tlsprobe.DefaultTimeout, "Network timeout")
	showPEM := fs.Bool("pem", false, "Include PEM-encoded certificates in output")
	offline := fs.Bool("offline", false, "Use cached CA bundles only")
	refreshBundles := fs.Bool("refresh-bundles", false, "Force refresh of cached CA bundles")
	cacheDir := fs.String("cache-dir", "", "Override CA bundle cache directory")
	noAIA := fs.Bool("no-aia", false, "Disable AIA issuer certificate fetching")

	reordered := reorderArgs(args, map[string]bool{
		"timeout":   true,
		"cache-dir": true,
	})
	if err := fs.Parse(reordered); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return exitOK
		}
		return exitUsage
	}
	if *timeout <= 0 {
		fmt.Fprintln(stderr, "domobs: --timeout must be greater than 0")
		return exitUsage
	}

	tgt, code := parseTargetArg(fs.Args(), stderr, printCertUsage)
	if code != exitOK {
		return code
	}

	probeOpts := tlsprobe.DefaultOptions()
	probeOpts.Timeout = *timeout

	_, peerCerts, err := tlsprobe.FetchCertificates(ctx, tgt, probeOpts)
	if err != nil {
		fmt.Fprintf(stderr, "domobs: %v\n", err)
		return exitRuntime
	}

	bundleOpts := certbundle.DefaultOptions()
	bundleOpts.CacheDir = *cacheDir
	bundleOpts.Refresh = *refreshBundles
	bundleOpts.Offline = *offline
	bundleOpts.FetchAIA = !*noAIA && !*offline
	bundleOpts.HTTPTimeout = *timeout

	store := certbundle.Load(ctx, bundleOpts)

	in := certanalysis.Input{
		Target:        tgt,
		ObservedAt:    time.Now().UTC(),
		Presented:     peerCerts,
		Candidates:    store.AllCandidates(),
		MozillaRoots:  store.RootPool,
		SystemRoots:   store.SystemRootPool,
		BundleSources: store.Sources,
		IncludePEM:    *showPEM,
	}
	if bundleOpts.FetchAIA {
		in.FetchAIA = func(ctx context.Context, rawURL string) ([]*certbundle.BundleCert, error) {
			return certbundle.FetchAIACert(ctx, rawURL, bundleOpts)
		}
	}

	report := certanalysis.Analyze(ctx, in)
	if len(store.Warnings) > 0 {
		report.Limitations = append(report.Limitations, store.Warnings...)
	}

	if *jsonOut {
		if err := output.WriteCertJSON(stdout, report); err != nil {
			fmt.Fprintf(stderr, "domobs: failed to write JSON output: %v\n", err)
			return exitRuntime
		}
		return exitOK
	}

	useColor := !*noColor && output.ShouldColorWriter(stdout)
	if err := output.FormatCert(stdout, report, output.Options{Color: useColor, ShowPEM: *showPEM}); err != nil {
		fmt.Fprintf(stderr, "domobs: failed to write output: %v\n", err)
		return exitRuntime
	}
	return exitOK
}

func runPQC(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("pqc", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() { printPQCUsage(stderr) }

	jsonOut := fs.Bool("json", false, "Output structured JSON")
	noColor := fs.Bool("no-color", false, "Disable ANSI color output")
	timeout := fs.Duration("timeout", tlsprobe.DefaultTimeout, "Network timeout")
	offline := fs.Bool("offline", false, "Use cached CA bundles only")
	refreshBundles := fs.Bool("refresh-bundles", false, "Force refresh of cached CA bundles")
	cacheDir := fs.String("cache-dir", "", "Override CA bundle cache directory")
	noAIA := fs.Bool("no-aia", false, "Disable AIA issuer certificate fetching")

	reordered := reorderArgs(args, map[string]bool{
		"timeout":   true,
		"cache-dir": true,
	})
	if err := fs.Parse(reordered); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return exitOK
		}
		return exitUsage
	}
	if *timeout <= 0 {
		fmt.Fprintln(stderr, "domobs: --timeout must be greater than 0")
		return exitUsage
	}

	tgt, code := parseTargetArg(fs.Args(), stderr, printPQCUsage)
	if code != exitOK {
		return code
	}

	probeOpts := tlsprobe.DefaultOptions()
	probeOpts.Timeout = *timeout

	tlsRes, err := tlsprobe.Probe(ctx, tgt, probeOpts)
	if err != nil {
		fmt.Fprintf(stderr, "domobs: %v\n", err)
		return exitRuntime
	}

	bundleOpts := certbundle.DefaultOptions()
	bundleOpts.CacheDir = *cacheDir
	bundleOpts.Refresh = *refreshBundles
	bundleOpts.Offline = *offline
	bundleOpts.FetchAIA = !*noAIA && !*offline
	bundleOpts.HTTPTimeout = *timeout

	store := certbundle.Load(ctx, bundleOpts)

	certIn := certanalysis.Input{
		Target:        tgt,
		ObservedAt:    tlsRes.ObservedAt,
		Presented:     tlsRes.PeerCertificates,
		Candidates:    store.AllCandidates(),
		MozillaRoots:  store.RootPool,
		SystemRoots:   store.SystemRootPool,
		BundleSources: store.Sources,
		IncludePEM:    false,
	}
	if bundleOpts.FetchAIA {
		certIn.FetchAIA = func(ctx context.Context, rawURL string) ([]*certbundle.BundleCert, error) {
			return certbundle.FetchAIACert(ctx, rawURL, bundleOpts)
		}
	}

	certRep := certanalysis.Analyze(ctx, certIn)
	if len(store.Warnings) > 0 {
		certRep.Limitations = append(certRep.Limitations, store.Warnings...)
	}

	report := pqcanalysis.Analyze(tlsRes, certRep)

	if *jsonOut {
		if err := output.WritePQCJSON(stdout, report); err != nil {
			fmt.Fprintf(stderr, "domobs: failed to write JSON output: %v\n", err)
			return exitRuntime
		}
		return exitOK
	}

	useColor := !*noColor && output.ShouldColorWriter(stdout)
	if err := output.FormatPQC(stdout, report, output.Options{Color: useColor}); err != nil {
		fmt.Fprintf(stderr, "domobs: failed to write output: %v\n", err)
		return exitRuntime
	}
	return exitOK
}
