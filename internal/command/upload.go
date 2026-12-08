// ABOUTME: Wires the `kunnus upload` subcommand for pushing an SBOM to the Kunnus platform.
// ABOUTME: All HTTP behaviour and validation live in internal/upload; this file is just flag plumbing.
package command

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"strings"

	"github.com/urfave/cli/v3"

	"github.com/think-ahead/kunnus-scanner/internal/upload"
)

// uploadCmd returns the `kunnus upload` command.
func uploadCmd() *cli.Command {
	return &cli.Command{
		Name:      "upload",
		Usage:     "upload an SBOM file to the Kunnus platform",
		ArgsUsage: "<sbom-file>",
		Description: "Sends only the SBOM file, its component version, the optional platform\n" +
			"component or product id, and the upload source. Pass the API key via the\n" +
			"KUNNUS_API_KEY environment variable: a key on the command line is visible\n" +
			"in process listings and shell history.",
		Flags: []cli.Flag{
			&cli.StringFlag{
				Name:    "url",
				Value:   upload.DefaultURL,
				Sources: cli.EnvVars("KUNNUS_UPLOAD_URL"),
				Usage:   "upload endpoint (https only, unless the host is loopback or --insecure-http is set)",
			},
			&cli.StringFlag{
				Name:     "api-key",
				Required: true,
				Sources:  cli.EnvVars("KUNNUS_API_KEY"),
				Usage:    "API key for the Kunnus platform; prefer the KUNNUS_API_KEY env var over this flag",
			},
			&cli.StringFlag{
				Name:    "component-id",
				Sources: cli.EnvVars("KUNNUS_COMPONENT_ID"),
				Usage:   "platform component UUID to file the SBOM under (excludes --product-id)",
			},
			&cli.StringFlag{
				Name:    "product-id",
				Sources: cli.EnvVars("KUNNUS_PRODUCT_ID"),
				Usage:   "platform product UUID to file the SBOM under (excludes --component-id)",
			},
			&cli.StringFlag{
				Name:    "component-version",
				Sources: cli.EnvVars("KUNNUS_COMPONENT_VERSION"),
				Usage:   "version the SBOM describes (default: read from the SBOM's root component)",
			},
			&cli.StringFlag{
				Name:    "source",
				Value:   upload.DefaultSource,
				Sources: cli.EnvVars("KUNNUS_UPLOAD_SOURCE"),
				Usage:   "how the SBOM reached the platform: " + strings.Join(upload.Sources(), " | "),
			},
			&cli.DurationFlag{
				Name:    "timeout",
				Value:   upload.DefaultTimeout,
				Sources: cli.EnvVars("KUNNUS_UPLOAD_TIMEOUT"),
				Usage:   "abort the upload after this long",
			},
			&cli.BoolFlag{
				Name:  "insecure-http",
				Usage: "allow a plain-http --url to a non-loopback host (sends the API key unencrypted)",
			},
		},
		Action: runUpload,
	}
}

func runUpload(ctx context.Context, cmd *cli.Command) error {
	file := cmd.Args().First()
	if file == "" {
		return errors.New("missing sbom file argument")
	}
	if cmd.NArg() > 1 {
		return fmt.Errorf("upload takes one sbom file, got %d arguments", cmd.NArg())
	}
	timeout := cmd.Duration("timeout")
	if timeout <= 0 {
		return fmt.Errorf("--timeout must be positive, got %s", timeout)
	}

	endpoint := cmd.String("url")
	insecure := cmd.Bool("insecure-http")
	if insecure && upload.IsInsecure(endpoint) {
		slog.Warn("INSECURE: --insecure-http is set; the API key and SBOM are sent unencrypted over plain http", "url", endpoint)
	}

	body, err := upload.Do(ctx, upload.Options{
		URL:               endpoint,
		APIKey:            cmd.String("api-key"),
		ComponentID:       cmd.String("component-id"),
		ProductID:         cmd.String("product-id"),
		Version:           cmd.String("component-version"),
		Source:            cmd.String("source"),
		File:              file,
		AllowInsecureHTTP: insecure,
		Timeout:           timeout,
	})
	if err != nil {
		// The error chain stays terse to avoid leaking the server's response
		// body (which may, on a misbehaving upstream, include echoed headers)
		// into stderr by default. Operators wanting the body can re-run with
		// --verbosity info; logging at info level keeps it off default stderr.
		if len(body) > 0 {
			slog.Info("upload server response body", "body", string(body))
		}
		return err
	}

	_, _ = fmt.Fprintln(os.Stdout, string(body))
	return nil
}
