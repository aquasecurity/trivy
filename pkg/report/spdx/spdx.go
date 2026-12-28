package spdx

import (
	"context"
	"encoding/json"
	"io"

	"github.com/spdx/tools-golang/spdx/v2/v2_3"
	"github.com/spdx/tools-golang/tagvalue"
	"golang.org/x/xerrors"

	spdxv2 "github.com/aquasecurity/trivy/pkg/sbom/spdx/v2"
	spdxv3 "github.com/aquasecurity/trivy/pkg/sbom/spdx/v3"
	"github.com/aquasecurity/trivy/pkg/types"
)

type Writer struct {
	output      io.Writer
	format      types.Format
	marshalerV2 *spdxv2.Marshaler
	marshalerV3 *spdxv3.Marshaler
}

func NewWriter(output io.Writer, version string, spdxFormat types.Format) Writer {
	return Writer{
		output:      output,
		format:      spdxFormat,
		marshalerV2: spdxv2.NewMarshaler(version),
		marshalerV3: spdxv3.NewMarshaler(version),
	}
}

func (w Writer) Write(ctx context.Context, report types.Report) error {
	if w.format == types.FormatSPDX3JSON {
		return w.writeSPDX3(ctx, report)
	}
	return w.writeSPDX2(ctx, report)
}

func (w Writer) writeSPDX2(ctx context.Context, report types.Report) error {
	spdxDoc, err := w.marshalerV2.MarshalReport(ctx, report)
	if err != nil {
		return xerrors.Errorf("failed to marshal spdx: %w", err)
	}

	if w.format == types.FormatSPDXJSON {
		if err := writeSPDXJson(spdxDoc, w.output); err != nil {
			return xerrors.Errorf("failed to save spdx json: %w", err)
		}
	} else {
		if err := tagvalue.Write(spdxDoc, w.output); err != nil {
			return xerrors.Errorf("failed to save spdx tag-value: %w", err)
		}
	}
	return nil
}

func (w Writer) writeSPDX3(ctx context.Context, report types.Report) error {
	spdxDoc, err := w.marshalerV3.MarshalReport(ctx, report)
	if err != nil {
		return xerrors.Errorf("failed to marshal spdx: %w", err)
	}

	if err = spdxv3.Write(spdxDoc, w.output); err != nil {
		return xerrors.Errorf("failed to save spdx3 json: %w", err)
	}
	return nil
}

// writeSPDXJson writes in human-readable format(multiple lines)
// use function from `github.com/spdx/tools-golang` after release https://github.com/spdx/tools-golang/pull/213
func writeSPDXJson(doc *v2_3.Document, w io.Writer) error {
	buf, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return err
	}

	_, err = w.Write(buf)
	if err != nil {
		return err
	}

	return nil
}
