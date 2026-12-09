// Package model defines shared observation metadata, findings, and status types
// used across all domobs commands and JSON outputs.
package model

import (
	"time"

	"github.com/UnitVectorY-Labs/domobs/internal/target"
)

// Severity represents the severity level of an observation finding.
type Severity string

const (
	SeverityInfo     Severity = "info"
	SeverityLow      Severity = "low"
	SeverityMedium   Severity = "medium"
	SeverityHigh     Severity = "high"
	SeverityCritical Severity = "critical"
)

// FindingStatus represents the confidence or applicability status of a finding.
type FindingStatus string

const (
	FindingConfirmed     FindingStatus = "confirmed"
	FindingInconclusive  FindingStatus = "inconclusive"
	FindingNotApplicable FindingStatus = "not_applicable"
)

// ProbeStatus represents the result of an active capability probe.
type ProbeStatus string

const (
	ProbeSupported    ProbeStatus = "supported"
	ProbeUnsupported  ProbeStatus = "unsupported"
	ProbeInconclusive ProbeStatus = "inconclusive"
)

// CriterionStatus represents the evaluation outcome of a policy or readiness criterion.
type CriterionStatus string

const (
	CriterionMeets             CriterionStatus = "meets"
	CriterionDoesNotMeet       CriterionStatus = "does_not_meet"
	CriterionPartiallyMeets    CriterionStatus = "partially_meets"
	CriterionNotApplicable     CriterionStatus = "not_applicable"
	CriterionUnableToDetermine CriterionStatus = "unable_to_determine"
)

// Finding represents a structured security, cryptographic, or configuration finding.
type Finding struct {
	ID          string        `json:"id"`
	Severity    Severity      `json:"severity"`
	Status      FindingStatus `json:"status"`
	Title       string        `json:"title"`
	Explanation string        `json:"explanation"`
	Evidence    []string      `json:"evidence,omitempty"`
	Remediation string        `json:"remediation,omitempty"`
	Scope       string        `json:"scope,omitempty"`
}

// ObservationMeta captures common metadata for any domobs observation output.
type ObservationMeta struct {
	ObservationType string         `json:"observation_type"`
	ObservedAt      time.Time      `json:"observed_at"`
	Target          *target.Target `json:"target"`
}
