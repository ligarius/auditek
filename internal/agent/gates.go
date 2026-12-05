package agent

import (
	"strings"
	"time"

	"auditek/internal/agent/state"
	"auditek/internal/agent/tools"
)

// gate decide si un intent puede ejecutarse. En supervisado, intrusive NUNCA se
// auto-aprueba (Approver humano; nil=fail-closed). En autónomo, solo las tools
// nativas proof-only se auto-aprueban CON declaración válida; el resto (exec_tool,
// deep) mantiene gate humano. El scope (Guard) es el muro duro en ambos modos.
func (s *session) gate(req ApprovalRequest) Decision {
	var dec Decision
	switch req.Class {
	case tools.ClassPassive:
		dec = Decision{Approved: true, Reason: "auto: passive"}
	case tools.ClassRecon:
		if !s.opts.Policy.GateRecon {
			dec = Decision{Approved: true, Reason: "auto: recon"}
		}
	case tools.ClassIntrusive:
		if s.opts.Policy.Autonomous && s.reg.IsProofOnly(req.Tool) {
			if err := validateDeclaration(req.Declaration, req.Target); err != nil {
				dec = Decision{Approved: false, Reason: "autónomo fail-closed: " + err.Error()}
			} else {
				dec = Decision{Approved: true, Reason: "auto: declarado → " + req.Declaration.Destination}
			}
		}
	}
	if !dec.Approved && dec.Reason == "" {
		if s.always[req.Tool+"|"+req.Target] {
			dec = Decision{Approved: true, Reason: "aprobación previa (siempre)"}
		} else if s.opts.Approver == nil {
			dec = Decision{Approved: false, Reason: "sin approver interactivo (fail-closed)"}
		} else {
			dec = s.opts.Approver(req)
		}
	}
	if dec.Always && dec.Approved {
		s.always[req.Tool+"|"+req.Target] = true
	}
	decision := "rejected"
	if dec.Approved {
		decision = "approved"
		if strings.HasPrefix(dec.Reason, "auto:") {
			decision = "auto"
		}
	}
	s.state.InsertApproval(state.Approval{
		IntentID: req.IntentID, Class: string(req.Class),
		Decision: decision, Reason: dec.Reason, DecidedAt: time.Now(),
	})
	return dec
}
