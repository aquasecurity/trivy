package parser

import (
	"fmt"
	"strings"

	"github.com/samber/lo"
	"gopkg.in/yaml.v3"

	xjson "github.com/aquasecurity/trivy/pkg/x/json"
)

type Manifest struct {
	FilePath string
	Content  *ManifestNode
}

func NewManifest(path string, root *ManifestNode) (*Manifest, error) {
	if root.Type != TagMap {
		return &Manifest{FilePath: path}, nil
	}

	root.Walk(func(n *ManifestNode) {
		n.FilePath = path
		switch v := n.Value.(type) {
		case []*ManifestNode:
			n.Value = lo.Filter(v, func(vv *ManifestNode, _ int) bool {
				return vv != nil
			})
		case map[string]*ManifestNode:
			n.Value = lo.OmitBy(v, func(_ string, vv *ManifestNode) bool {
				return vv == nil
			})
		}
	})
	return &Manifest{
		FilePath: path,
		Content:  root,
	}, nil
}

func (m *Manifest) ToRego() any {
	if m.Content == nil {
		return nil
	}
	return m.Content.ToRego()
}

// expand returns the objects of a Kubernetes list as separate manifests.
// A list without objects and any other manifest are returned as is.
func (m *Manifest) expand() []*Manifest {
	if m.Content == nil {
		return []*Manifest{m}
	}

	list := m.Content.Value.(map[string]*ManifestNode)
	kind, ok := list["kind"]
	if !ok {
		return []*Manifest{m}
	}
	kindName, _ := kind.Value.(string)
	itemKind, ok := strings.CutSuffix(kindName, "List")
	if !ok {
		return []*Manifest{m}
	}
	items, ok := list["items"]
	if !ok || items.Type != TagSlice {
		return []*Manifest{m}
	}

	var manifests []*Manifest
	for _, item := range items.Value.([]*ManifestNode) {
		if item.Type != TagMap {
			continue
		}

		// The API server omits apiVersion and kind from the items of typed lists.
		if itemKind != "" {
			fields := item.Value.(map[string]*ManifestNode)
			if _, ok := fields["kind"]; !ok {
				node := *kind
				node.Value = itemKind
				fields["kind"] = &node
			}
			if apiVersion, ok := list["apiVersion"]; ok && fields["apiVersion"] == nil {
				fields["apiVersion"] = apiVersion
			}
		}

		itemManifest := &Manifest{
			FilePath: m.FilePath,
			Content:  item,
		}
		manifests = append(manifests, itemManifest.expand()...)
	}
	// Keep the list so that the file is still reported.
	if len(manifests) == 0 {
		return []*Manifest{m}
	}
	return manifests
}

func ManifestFromJSON(path string, data []byte) (*Manifest, error) {
	var root = &ManifestNode{}
	if err := xjson.Unmarshal(data, root); err != nil {
		return nil, fmt.Errorf("unmarshal json: %w", err)
	}

	return NewManifest(path, root)
}

func ManifestFromYAML(path string, data []byte) (*Manifest, error) {
	var root = &ManifestNode{}
	if err := yaml.Unmarshal(data, root); err != nil {
		return nil, fmt.Errorf("unmarshal yaml: %w", err)
	}

	return NewManifest(path, root)
}
