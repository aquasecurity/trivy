package walker

import (
	"io"
	"testing"

	"github.com/masahiro331/go-disk/types"
)

type fakePartition struct {
	name     string
	bootable bool
	diskType []byte
}

func (p fakePartition) Bootable() bool                     { return p.bootable }
func (p fakePartition) GetStartSector() uint64             { return 0 }
func (p fakePartition) Name() string                       { return p.name }
func (p fakePartition) GetType() []byte                    { return p.diskType }
func (p fakePartition) GetSize() uint64                    { return 0 }
func (p fakePartition) IsSupported() bool                  { return true }
func (p fakePartition) GetSectionReader() io.SectionReader { return io.SectionReader{} }

var _ types.Partition = fakePartition{}

func TestShouldSkip(t *testing.T) {
	tests := []struct {
		name      string
		partition fakePartition
		want      bool
	}{
		{
			name:      "ubuntu cloud image root partition",
			partition: fakePartition{name: "cloudimg-rootfs", diskType: []byte{0x83}},
			want:      false,
		},
		{
			name:      "almalinux generic cloud root partition",
			partition: fakePartition{name: "root", diskType: []byte{0x83}},
			want:      false,
		},
		{
			name:      "amazonlinux root partition",
			partition: fakePartition{name: "Linux", diskType: []byte{0x83}},
			want:      false,
		},
		{
			name:      "unnamed partition falling back to its index",
			partition: fakePartition{name: "0", diskType: []byte{0x83}},
			want:      false,
		},
		{
			name:      "unknown partition name",
			partition: fakePartition{name: "efi", diskType: []byte{0xef}},
			want:      true,
		},
		{
			name:      "empty partition",
			partition: fakePartition{name: "root", diskType: []byte{0x00}},
			want:      true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := shouldSkip(tt.partition); got != tt.want {
				t.Errorf("shouldSkip() = %v, want %v", got, tt.want)
			}
		})
	}
}
