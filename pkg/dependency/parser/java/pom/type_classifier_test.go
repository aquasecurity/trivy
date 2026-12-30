package pom_test

import (
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/aquasecurity/trivy/pkg/dependency/parser/java/pom"
)

func TestPom_Parse_TypeAndClassifier(t *testing.T) {
	const depPOM = `<?xml version="1.0" encoding="UTF-8"?>
<project>
  <modelVersion>4.0.0</modelVersion>
  <groupId>org.example</groupId>
  <artifactId>lib</artifactId>
  <version>3.9.2</version>
  <dependencies>
    <dependency>
      <groupId>org.example</groupId>
      <artifactId>transitive</artifactId>
      <version>1.0.0</version>
    </dependency>
  </dependencies>
</project>`

	repo := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/org/example/lib/3.9.2/lib-3.9.2.pom":
			_, _ = w.Write([]byte(depPOM))
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(repo.Close)

	tests := []struct {
		name     string
		pomXML   string
		wantPkgs []string // "name:version"
	}{
		{
			name: "test-jar before regular jar keeps regular jar and transitives",
			pomXML: `<?xml version="1.0" encoding="UTF-8"?>
<project>
  <modelVersion>4.0.0</modelVersion>
  <groupId>com.example</groupId>
  <artifactId>demo</artifactId>
  <version>1.0.0</version>
  <dependencies>
    <dependency>
      <groupId>org.example</groupId>
      <artifactId>lib</artifactId>
      <version>3.9.2</version>
      <type>test-jar</type>
      <scope>test</scope>
    </dependency>
    <dependency>
      <groupId>org.example</groupId>
      <artifactId>lib</artifactId>
      <version>3.9.2</version>
    </dependency>
  </dependencies>
</project>`,
			wantPkgs: []string{
				"com.example:demo:1.0.0",
				"org.example:lib:3.9.2",
				"org.example:transitive:1.0.0",
			},
		},
		{
			name: "classifier tests before regular jar keeps regular jar",
			pomXML: `<?xml version="1.0" encoding="UTF-8"?>
<project>
  <modelVersion>4.0.0</modelVersion>
  <groupId>com.example</groupId>
  <artifactId>demo</artifactId>
  <version>1.0.0</version>
  <dependencies>
    <dependency>
      <groupId>org.example</groupId>
      <artifactId>lib</artifactId>
      <version>3.9.2</version>
      <classifier>tests</classifier>
      <scope>test</scope>
    </dependency>
    <dependency>
      <groupId>org.example</groupId>
      <artifactId>lib</artifactId>
      <version>3.9.2</version>
    </dependency>
  </dependencies>
</project>`,
			wantPkgs: []string{
				"com.example:demo:1.0.0",
				"org.example:lib:3.9.2",
				"org.example:transitive:1.0.0",
			},
		},
		{
			name: "dependencyManagement test-jar does not leak test scope to regular jar",
			pomXML: `<?xml version="1.0" encoding="UTF-8"?>
<project>
  <modelVersion>4.0.0</modelVersion>
  <groupId>com.example</groupId>
  <artifactId>demo</artifactId>
  <version>1.0.0</version>
  <dependencyManagement>
    <dependencies>
      <dependency>
        <groupId>org.example</groupId>
        <artifactId>lib</artifactId>
        <version>3.8.0</version>
        <type>test-jar</type>
        <scope>test</scope>
      </dependency>
      <dependency>
        <groupId>org.example</groupId>
        <artifactId>lib</artifactId>
        <version>3.9.2</version>
      </dependency>
    </dependencies>
  </dependencyManagement>
  <dependencies>
    <dependency>
      <groupId>org.example</groupId>
      <artifactId>lib</artifactId>
    </dependency>
  </dependencies>
</project>`,
			wantPkgs: []string{
				"com.example:demo:1.0.0",
				"org.example:lib:3.9.2",
				"org.example:transitive:1.0.0",
			},
		},
		{
			name: "compile-scoped test-jar and regular jar with different versions both kept",
			pomXML: `<?xml version="1.0" encoding="UTF-8"?>
<project>
  <modelVersion>4.0.0</modelVersion>
  <groupId>com.example</groupId>
  <artifactId>demo</artifactId>
  <version>1.0.0</version>
  <dependencies>
    <dependency>
      <groupId>org.example</groupId>
      <artifactId>lib</artifactId>
      <version>3.8.0</version>
      <type>test-jar</type>
    </dependency>
    <dependency>
      <groupId>org.example</groupId>
      <artifactId>lib</artifactId>
      <version>3.9.2</version>
    </dependency>
  </dependencies>
</project>`,
			wantPkgs: []string{
				"com.example:demo:1.0.0",
				"org.example:lib:3.8.0",
				"org.example:lib:3.9.2",
				"org.example:transitive:1.0.0",
			},
		},
		{
			name: "exclusions still match by groupId:artifactId regardless of type",
			pomXML: `<?xml version="1.0" encoding="UTF-8"?>
<project>
  <modelVersion>4.0.0</modelVersion>
  <groupId>com.example</groupId>
  <artifactId>demo</artifactId>
  <version>1.0.0</version>
  <dependencies>
    <dependency>
      <groupId>org.example</groupId>
      <artifactId>lib</artifactId>
      <version>3.9.2</version>
      <exclusions>
        <exclusion>
          <groupId>org.example</groupId>
          <artifactId>transitive</artifactId>
        </exclusion>
      </exclusions>
    </dependency>
  </dependencies>
</project>`,
			wantPkgs: []string{
				"com.example:demo:1.0.0",
				"org.example:lib:3.9.2",
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			p := pom.NewParser(filepath.Join(t.TempDir(), "pom.xml"), pom.WithDefaultRepo(repo.URL, true, true))
			pkgs, _, err := p.Parse(t.Context(), strings.NewReader(tt.pomXML))
			require.NoError(t, err)

			got := make([]string, 0, len(pkgs))
			for _, pkg := range pkgs {
				got = append(got, pkg.Name+":"+pkg.Version)
			}
			assert.ElementsMatch(t, tt.wantPkgs, got)

			// Verify no duplicate package IDs
			seenIDs := make(map[string]struct{}, len(pkgs))
			for _, pkg := range pkgs {
				_, dup := seenIDs[pkg.ID]
				assert.False(t, dup, "duplicate package ID %s", pkg.ID)
				seenIDs[pkg.ID] = struct{}{}
			}
		})
	}
}
