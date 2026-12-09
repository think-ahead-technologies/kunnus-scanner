// ABOUTME: Wires the `kunnus upload` subcommand for pushing an SBOM to the Kunnus platform.
// ABOUTME: All HTTP behaviour lives in internal/upload; this file is just flag plumbing.
package command

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"

	"github.com/urfave/cli/v3"

	"github.com/think-ahead/kunnus-scanner/internal/upload"
)

// uploadCmd returns the `kunnus upload` command.
func uploadCmd() *cli.Command {
	return &cli.Command{
		Name:      "upload",
		Usage:     "upload an SBOM file to the Kunnus platform",
		ArgsUsage: "<sbom-file>",
		Flags: []cli.Flag{
			&cli.StringFlag{
				Name:    "url",
				Value:   upload.DefaultURL,
				Sources: cli.EnvVars("KUNNUS_UPLOAD_URL"),
				Usage:   "upload endpoint",
			},
			&cli.StringFlag{
				Name:     "api-key",
				Required: true,
				Sources:  cli.EnvVars("KUNNUS_API_KEY"),
				Usage:    "API key for the Kunnus platform",
			},
			&cli.StringFlag{
				Name:     "sbom-version",
				Required: true,
				Sources:  cli.EnvVars("KUNNUS_SBOM_VERSION"),
				Usage:    "version the SBOM describes, e.g. the release tag",
			},
			&cli.StringFlag{
				Name:    "component-id",
				Sources: cli.EnvVars("KUNNUS_COMPONENT_ID"),
				Usage:   "associate the SBOM with this component on the platform",
			},
			&cli.StringFlag{
				Name:    "product-id",
				Sources: cli.EnvVars("KUNNUS_PRODUCT_ID"),
				Usage:   "associate the SBOM with this product on the platform",
			},
			&cli.StringFlag{
				Name:    "source",
				Sources: cli.EnvVars("KUNNUS_UPLOAD_SOURCE"),
				Usage:   "where the upload comes from: api, github_action, gitlab_ci, jenkins or other_ci (default: detected from the CI environment)",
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

	source := cmd.String("source")
	if source == "" {
		source = detectUploadSource(os.Getenv)
	}

	body, err := upload.Do(ctx, upload.Options{
		URL:         cmd.String("url"),
		APIKey:      cmd.String("api-key"),
		Version:     cmd.String("sbom-version"),
		ComponentID: cmd.String("component-id"),
		ProductID:   cmd.String("product-id"),
		Source:      source,
		File:        file,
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

// detectUploadSource names the CI system the CLI runs in, using each system's
// own marker variable; outside any CI the upload counts as a plain API call.
func detectUploadSource(getenv func(string) string) string {
	switch {
	case getenv("GITHUB_ACTIONS") == "true":
		return "github_action"
	case getenv("GITLAB_CI") == "true":
		return "gitlab_ci"
	case getenv("JENKINS_URL") != "":
		return "jenkins"
	case getenv("CI") != "":
		return "other_ci"
	default:
		return "api"
	}
}
