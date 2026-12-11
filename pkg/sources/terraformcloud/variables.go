package terraformcloud

import (
	"errors"
	"fmt"

	"github.com/trufflesecurity/trufflehog/v3/pkg/common"
	"github.com/trufflesecurity/trufflehog/v3/pkg/context"
	"github.com/trufflesecurity/trufflehog/v3/pkg/pb/source_metadatapb"
	"github.com/trufflesecurity/trufflehog/v3/pkg/sources"
)

// chunkWorkspaceVariables scans the variables set directly on a workspace.
func (s *Source) chunkWorkspaceVariables(ctx context.Context, ws Workspace, reporter sources.ChunkReporter) error {
	vars, err := listAll[variable](ctx, s, "workspaces/"+ws.ID+"/vars", nil)
	if err != nil {
		return s.unitErr(ctx, reporter, fmt.Errorf("failed to list variables of workspace %q: %w", ws.Display(), err))
	}
	link := s.endpoint.JoinPath("app", ws.Organization, "workspaces", ws.Name, "variables").String()
	return s.chunkVariables(ctx, vars, reporter, func(v variable) *source_metadatapb.TerraformCloud {
		return &source_metadatapb.TerraformCloud{
			Organization:     ws.Organization,
			Workspace:        ws.Name,
			WorkspaceId:      ws.ID,
			VariableKey:      v.Attributes.Key,
			VariableCategory: v.Attributes.Category,
			Link:             link,
		}
	})
}

// chunkVariableSet scans the variables of a variable set.
func (s *Source) chunkVariableSet(ctx context.Context, vs VariableSet, reporter sources.ChunkReporter) error {
	ctx = context.WithValues(ctx, "variable_set_id", vs.ID)
	if vs.Name == "" || vs.Organization == "" {
		resolved, err := s.resolveVariableSet(ctx, vs.ID)
		if err != nil {
			return s.unitErr(ctx, reporter, fmt.Errorf("failed to look up variable set %q: %w", vs.ID, err))
		}
		vs = resolved
	}
	ctx = context.WithValues(ctx, "organization", vs.Organization, "variable_set", vs.Name)

	vars, err := listAll[variable](ctx, s, "varsets/"+vs.ID+"/relationships/vars", nil)
	if err != nil {
		return s.unitErr(ctx, reporter, fmt.Errorf("failed to list variables of variable set %q: %w", vs.Display(), err))
	}
	link := s.endpoint.JoinPath("app", vs.Organization, "settings", "varsets", vs.ID).String()
	return s.chunkVariables(ctx, vars, reporter, func(v variable) *source_metadatapb.TerraformCloud {
		return &source_metadatapb.TerraformCloud{
			Organization:     vs.Organization,
			VariableSet:      vs.Name,
			VariableSetId:    vs.ID,
			VariableKey:      v.Attributes.Key,
			VariableCategory: v.Attributes.Category,
			Link:             link,
		}
	})
}

func (s *Source) resolveVariableSet(ctx context.Context, id string) (VariableSet, error) {
	var resp single[variableSet]
	if err := s.getJSON(ctx, "varsets/"+id, nil, &resp); err != nil {
		return VariableSet{}, err
	}
	vs := VariableSet{ID: resp.Data.ID, Name: resp.Data.Attributes.Name}
	if org := resp.Data.Relationships.Organization.Data; org != nil {
		vs.Organization = org.ID
	}
	if vs.ID == "" || vs.Name == "" || vs.Organization == "" {
		return VariableSet{}, errors.New("incomplete variable set response")
	}
	return vs, nil
}

// chunkVariables sends one chunk per non-sensitive variable. The chunk is
// "key=value", so detectors that look for a keyword near the secret, such as
// AWS_SECRET_ACCESS_KEY, can match. The API never returns sensitive values.
func (s *Source) chunkVariables(
	ctx context.Context,
	vars []variable,
	reporter sources.ChunkReporter,
	metadata func(variable) *source_metadatapb.TerraformCloud,
) error {
	var scanned, sensitive int
	for _, v := range vars {
		if common.IsDone(ctx) {
			return ctx.Err()
		}
		if v.Attributes.Sensitive {
			sensitive++
			continue
		}
		if v.Attributes.Value == "" {
			continue
		}
		scanned++
		chunk := sources.Chunk{
			SourceName: s.name,
			SourceID:   s.SourceID(),
			SourceType: s.Type(),
			JobID:      s.JobID(),
			SourceMetadata: &source_metadatapb.MetaData{
				Data: &source_metadatapb.MetaData_TerraformCloud{TerraformCloud: metadata(v)},
			},
			Data:         []byte(v.Attributes.Key + "=" + v.Attributes.Value + "\n"),
			SourceVerify: s.verify,
		}
		if err := reporter.ChunkOk(ctx, chunk); err != nil {
			return err
		}
	}
	ctx.Logger().V(2).Info("scanned variables", "scanned", scanned, "sensitive_skipped", sensitive, "total", len(vars))
	return nil
}
