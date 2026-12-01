// Package openclaw discovers OpenClaw skills (SPEC §4.2.4).
package openclaw

import (
	"path/filepath"

	"github.com/nahoomg/vetkit/internal/discover/common"
	"github.com/nahoomg/vetkit/internal/model"
)

// Env describes where to look.
type Env struct {
	Home   string
	Limits common.Limits
}

// SkillDirs returns the user-level skill directories OpenClaw loads.
func (e Env) SkillDirs() []string {
	return []string{
		filepath.Join(e.Home, ".openclaw", "skills"),
		filepath.Join(e.Home, ".openclaw", "workspace", "skills"),
		filepath.Join(e.Home, ".openclaw", "workspace", ".agents", "skills"),
		filepath.Join(e.Home, ".agents", "skills"),
	}
}

// User discovers OpenClaw skills. Each skill's {baseDir} resolves to its folder.
func User(e Env) common.Result {
	var r common.Result
	r.Check(filepath.Join(e.Home, ".openclaw"))
	ctx := common.Ctx{Agent: model.AgentOpenClaw, Scope: "user", Base: e.Home, Home: e.Home, Limits: e.Limits}
	for _, dir := range e.SkillDirs() {
		for _, d := range common.SkillDirs(dir) {
			c, w := common.Skill(d, ctx)
			r.Components = append(r.Components, c)
			r.Warnings = append(r.Warnings, w...)
		}
	}
	return r
}
