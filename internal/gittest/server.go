//go:build unix

package gittest

import (
	"errors"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"github.com/go-git/go-git/v6"
	"github.com/go-git/go-git/v6/config"
	"github.com/go-git/go-git/v6/plumbing"
	"github.com/go-git/go-git/v6/plumbing/client"
	"github.com/go-git/go-git/v6/plumbing/object"
	"github.com/go-git/go-git/v6/plumbing/transport/http"
	"github.com/sosedoff/gitkit"
	"github.com/stretchr/testify/require"

	"github.com/aquasecurity/trivy/internal/testutil"
)

var signature = &object.Signature{
	Name:  "Test",
	Email: "test@example.com",
	When:  time.Now(),
}

// Options contains configuration options for git server authentication
type Options struct {
	Username string
	Password string
}

// setupGitServer creates and starts a git server with the given bare repository directory
func setupGitServer(t *testing.T, bareDir string, opts Options) *httptest.Server {
	hasAuth := opts.Username != "" && opts.Password != ""
	service := gitkit.New(gitkit.Config{
		Dir:  bareDir,
		Auth: hasAuth,
	})
	if hasAuth {
		service.AuthFunc = func(cred gitkit.Credential, _ *gitkit.Request) (bool, error) {
			return cred.Username == opts.Username && cred.Password == opts.Password, nil
		}
	}
	err := service.Setup()
	require.NoError(t, err)

	ts := httptest.NewTestServer(t, service)
	ts.Start()
	return ts
}

func NewServer(t *testing.T, repo, dir string, opts Options) *httptest.Server {
	wtDir := t.TempDir()
	r := Init(t, wtDir)
	testutil.CopyDir(t, dir, wtDir)
	CommitAll(t, r, "initial commit")

	// Create a bare repository
	bareDir := t.TempDir()
	gitDir := filepath.Join(bareDir, repo+".git")
	bare, err := git.PlainClone(gitDir, &git.CloneOptions{URL: wtDir, Bare: true})
	require.NoError(t, err)
	require.NoError(t, bare.Close())

	return setupGitServer(t, bareDir, opts)
}

func NewServerWithRepository(t *testing.T, repo, dir string, opts Options) *httptest.Server {
	// Create a bare repository
	bareDir := t.TempDir()
	gitDir := filepath.Join(bareDir, repo+".git")

	// Clone the existing repository as a bare repository
	r, err := git.PlainClone(gitDir, &git.CloneOptions{
		URL:  dir,
		Tags: plumbing.AllTags,
		Bare: true,
	})
	require.NoError(t, err)
	t.Cleanup(func() { _ = r.Close() })

	// Fetch all remote branches and create local branches
	err = r.Fetch(&git.FetchOptions{
		RefSpecs: []config.RefSpec{
			"+refs/remotes/origin/*:refs/heads/*",
		},
		Tags: plumbing.AllTags,
	})
	if err != nil && !errors.Is(err, git.NoErrAlreadyUpToDate) {
		require.NoError(t, err)
	}

	return setupGitServer(t, bareDir, opts)
}

// NewTestServer creates a git server with the local copy of "github.com/aquasecurity/trivy-test-repo".
// If the test repository doesn't exist, it suggests running 'mage test:unit'.
func NewTestServer(t *testing.T, opts Options) *httptest.Server {
	_, filePath, _, _ := runtime.Caller(0)
	dir := filepath.Join(filepath.Dir(filePath), "testdata", "test-repo")

	if _, err := os.Stat(dir); os.IsNotExist(err) {
		require.Fail(t, "test-repo not found. Please run 'mage test:unit' to set up the test fixtures")
	}

	return NewServerWithRepository(t, "test-repo", dir, opts)
}

func Init(t *testing.T, dir string, opts ...git.InitOption) *git.Repository {
	t.Helper()
	r, err := git.PlainInit(dir, false, opts...)
	require.NoError(t, err)
	t.Cleanup(func() { _ = r.Close() })
	disableSigning(t, r)
	return r
}

func Clone(t *testing.T, ts *httptest.Server, repo, worktree string, opts Options) *git.Repository {
	cloneOptions := git.CloneOptions{
		URL: ts.URL + "/" + repo + ".git",
	}

	if opts.Username != "" && opts.Password != "" {
		cloneOptions.ClientOptions = append(cloneOptions.ClientOptions, client.WithHTTPAuth(&http.BasicAuth{
			Username: opts.Username,
			Password: opts.Password,
		}))
	}

	r, err := git.PlainClone(worktree, &cloneOptions)
	require.NoError(t, err)
	t.Cleanup(func() { _ = r.Close() })
	disableSigning(t, r)

	return r
}

func disableSigning(t *testing.T, r *git.Repository) {
	t.Helper()
	cfg, err := r.Config()
	require.NoError(t, err)
	cfg.Commit.GpgSign = config.OptBoolFalse
	cfg.Tag.GpgSign = config.OptBoolFalse
	require.NoError(t, r.SetConfig(cfg))
}

func CommitAll(t *testing.T, r *git.Repository, msg string) {
	w, err := r.Worktree()
	require.NoError(t, err)

	_, err = w.Add(".")
	require.NoError(t, err)

	_, err = w.Commit(msg, &git.CommitOptions{
		Author: signature,
	})
	require.NoError(t, err)
}

func SetTag(t *testing.T, r *git.Repository, tag string) {
	h, err := r.Head()
	require.NoError(t, err)

	t.Logf("git tag -a %s %s -m \"%s\"", tag, h.Hash(), tag)
	_, err = r.CreateTag(tag, h.Hash(), &git.CreateTagOptions{
		Tagger:  signature,
		Message: tag,
	})
	require.NoError(t, err)
}

func PushTags(t *testing.T, r *git.Repository) {
	t.Log("git push --tags")
	err := r.Push(&git.PushOptions{
		RemoteName: "origin",
		RefSpecs:   []config.RefSpec{"refs/tags/*:refs/tags/*"},
	})

	if err != nil {
		if errors.Is(err, git.NoErrAlreadyUpToDate) {
			return
		}
		require.NoError(t, err)
	}
}

func CreateRemoteBranch(t *testing.T, r *git.Repository, branchName string) {
	wt, err := r.Worktree()
	require.NoError(t, err)

	ref := plumbing.NewBranchReferenceName(branchName)
	err = wt.Checkout(&git.CheckoutOptions{
		Branch: ref,
		Create: true,
	})
	require.NoError(t, err)
	defer func() {
		require.NoError(t, wt.Checkout(&git.CheckoutOptions{}))
	}()

	err = r.Push(&git.PushOptions{
		RemoteName: "origin",
		RefSpecs:   []config.RefSpec{config.RefSpec(ref + ":" + ref)},
	})
	require.NoError(t, err)
}
