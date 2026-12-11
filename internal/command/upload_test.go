// ABOUTME: Tests for the upload command's CI detection, which picks the
// ABOUTME: platform's upload source from the environment the CLI runs in.
package command

import "testing"

func TestDetectUploadSource(t *testing.T) {
	cases := []struct {
		name string
		env  map[string]string
		want string
	}{
		{"github actions", map[string]string{"GITHUB_ACTIONS": "true", "CI": "true"}, "github_action"},
		{"gitlab ci", map[string]string{"GITLAB_CI": "true", "CI": "true"}, "gitlab_ci"},
		{"jenkins", map[string]string{"JENKINS_URL": "https://ci.example/"}, "jenkins"},
		{"other ci", map[string]string{"CI": "true"}, "other_ci"},
		{"other ci, CI=1", map[string]string{"CI": "1"}, "other_ci"},
		// CI=false is a common way to say "not in CI" (Create React App and
		// local scripts set it); it must not label the upload as CI.
		{"CI=false", map[string]string{"CI": "false"}, "api"},
		{"CI=FALSE", map[string]string{"CI": "FALSE"}, "api"},
		{"CI=0", map[string]string{"CI": "0"}, "api"},
		{"CI= false ", map[string]string{"CI": " false "}, "api"},
		{"laptop", map[string]string{}, "api"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := detectUploadSource(func(k string) string { return tc.env[k] })
			if got != tc.want {
				t.Errorf("detectUploadSource = %q, want %q", got, tc.want)
			}
		})
	}
}
