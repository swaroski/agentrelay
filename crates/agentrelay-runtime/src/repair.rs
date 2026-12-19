//! Permanent repair pipeline for defects found during recovery.
//!
//! Patches are validated in an isolated git worktree, checked against a
//! protected-path policy before any test runs, and promoted only after tests
//! pass and the approval policy is satisfied. This module records promotion
//! decisions; it does not merge or deploy code itself.

use std::fs::File;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use agentrelay_core::{AgentId, TrustDomain};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RepairState {
    Proposed,
    Quarantined,
    Validating,
    Rejected,
    Approved,
    Deployed,
    RolledBack,
    Deprecated,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RepairValidation {
    pub passed: bool,
    pub changed_paths: Vec<String>,
    pub protected_violations: Vec<String>,
    pub tests_passed: bool,
    pub tests_exit_code: Option<i32>,
    pub tests_timed_out: bool,
    pub output_excerpt: String,
    pub reason: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RepairProposal {
    pub id: Uuid,
    pub tenant: TrustDomain,
    pub defect_summary: String,
    pub patch: String,
    pub author: AgentId,
    pub state: RepairState,
    pub validation: Option<RepairValidation>,
    pub approved_by: Option<String>,
    pub approved_at: Option<DateTime<Utc>>,
    pub deployed_at: Option<DateTime<Utc>>,
    pub created_at: DateTime<Utc>,
}

impl RepairProposal {
    pub fn new(
        tenant: TrustDomain,
        author: AgentId,
        defect_summary: impl Into<String>,
        patch: impl Into<String>,
    ) -> Self {
        Self {
            id: Uuid::now_v7(),
            tenant,
            defect_summary: defect_summary.into(),
            patch: patch.into(),
            author,
            state: RepairState::Proposed,
            validation: None,
            approved_by: None,
            approved_at: None,
            deployed_at: None,
            created_at: Utc::now(),
        }
    }
}

#[derive(Debug, Clone)]
pub struct RepairPolicy {
    /// Repo-relative path prefixes that a patch may never touch. Checked
    /// before the test command runs.
    pub protected_paths: Vec<String>,
    /// Command and arguments run in the isolated worktree.
    pub test_command: Vec<String>,
    pub timeout_seconds: u64,
    pub require_human_approval: bool,
    pub allow_auto_deploy: bool,
}

impl Default for RepairPolicy {
    fn default() -> Self {
        Self {
            protected_paths: vec![
                "crates/agentrelay-core/src/identity.rs".into(),
                "crates/agentrelay-core/src/capability.rs".into(),
                "crates/agentrelay-grant/".into(),
                "crates/agentrelay-policy/src/".into(),
                "crates/agentrelay-audit/src/".into(),
                "crates/agentrelay-gateway/src/authorizer.rs".into(),
                ".github/".into(),
                "deny.toml".into(),
                "deploy/docker/".into(),
            ],
            test_command: Vec::new(),
            timeout_seconds: 60,
            require_human_approval: true,
            allow_auto_deploy: false,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum RepairError {
    #[error("repair policy error: {0}")]
    Policy(String),
    #[error("git error: {0}")]
    Git(String),
    #[error("repair I/O error: {0}")]
    Io(String),
    #[error("repair state error: {0}")]
    State(String),
    #[error("human approval is required before deployment")]
    ApprovalRequired,
}

fn git(dir: &Path, args: &[&str]) -> Result<std::process::Output, RepairError> {
    Command::new("git")
        .current_dir(dir)
        .args(args)
        .output()
        .map_err(|e| RepairError::Io(e.to_string()))
}

fn excerpt(path: &Path, limit: usize) -> String {
    let bytes = std::fs::read(path).unwrap_or_default();
    let end = bytes.len().min(limit);
    let text = String::from_utf8_lossy(&bytes[..end]);
    if bytes.len() > limit {
        format!("{text}\n[truncated]")
    } else {
        text.into_owned()
    }
}

fn run_test_command(
    policy: &RepairPolicy,
    worktree: &Path,
    logs: &Path,
) -> Result<(bool, Option<i32>, bool, String), RepairError> {
    let Some((program, args)) = policy.test_command.split_first() else {
        return Err(RepairError::Policy("test_command is empty".into()));
    };
    let stdout_path = logs.join("stdout.log");
    let stderr_path = logs.join("stderr.log");
    let stdout = File::create(&stdout_path).map_err(|e| RepairError::Io(e.to_string()))?;
    let stderr = File::create(&stderr_path).map_err(|e| RepairError::Io(e.to_string()))?;
    let mut child = Command::new(program)
        .args(args)
        .current_dir(worktree)
        .stdin(Stdio::null())
        .stdout(Stdio::from(stdout))
        .stderr(Stdio::from(stderr))
        .spawn()
        .map_err(|e| RepairError::Io(e.to_string()))?;
    let deadline = Instant::now() + Duration::from_secs(policy.timeout_seconds.max(1));
    loop {
        match child
            .try_wait()
            .map_err(|e| RepairError::Io(e.to_string()))?
        {
            Some(status) => {
                let mut out = excerpt(&stdout_path, 4096);
                let err = excerpt(&stderr_path, 4096);
                if !err.is_empty() {
                    out.push('\n');
                    out.push_str(&err);
                }
                return Ok((status.success(), status.code(), false, out));
            }
            None if Instant::now() >= deadline => {
                let _ = child.kill();
                let _ = child.wait();
                return Ok((
                    false,
                    None,
                    true,
                    format!(
                        "test command timed out after {}s",
                        policy.timeout_seconds.max(1)
                    ),
                ));
            }
            None => std::thread::sleep(Duration::from_millis(25)),
        }
    }
}

fn parse_changed_paths(status_output: &str) -> Vec<String> {
    let mut paths: Vec<String> = status_output
        .lines()
        .filter_map(|line| {
            if line.len() < 4 {
                return None;
            }
            let path = line[3..].trim();
            let path = path.rsplit(" -> ").next().unwrap_or(path);
            let path = path.trim_matches('"').to_owned();
            (!path.is_empty()).then_some(path)
        })
        .collect();
    paths.sort();
    paths.dedup();
    paths
}

impl RepairProposal {
    /// Validate the patch in a detached git worktree at `base_rev`. The
    /// proposal moves to `Quarantined` when validation passes or `Rejected`
    /// otherwise.
    pub fn validate(
        &mut self,
        repo: &Path,
        base_rev: &str,
        policy: &RepairPolicy,
    ) -> Result<RepairValidation, RepairError> {
        if !matches!(
            self.state,
            RepairState::Proposed | RepairState::Quarantined | RepairState::Rejected
        ) {
            return Err(RepairError::State(format!(
                "cannot validate a patch in state {:?}",
                self.state
            )));
        }
        if policy.test_command.is_empty() {
            return Err(RepairError::Policy(
                "test_command must be configured before validation".into(),
            ));
        }
        self.state = RepairState::Validating;
        let work_root: PathBuf =
            std::env::temp_dir().join(format!("agentrelay-repair-{}", Uuid::now_v7()));
        let worktree = work_root.join("tree");
        std::fs::create_dir_all(&work_root).map_err(|e| RepairError::Io(e.to_string()))?;
        let patch_path = work_root.join("proposal.diff");
        std::fs::write(&patch_path, &self.patch).map_err(|e| RepairError::Io(e.to_string()))?;

        let cleanup = |repo: &Path, worktree: &Path, work_root: &Path| {
            let _ = git(
                repo,
                &[
                    "worktree",
                    "remove",
                    "--force",
                    worktree.to_str().unwrap_or_default(),
                ],
            );
            let _ = std::fs::remove_dir_all(work_root);
            let _ = git(repo, &["worktree", "prune"]);
        };

        let worktree_arg = worktree.to_string_lossy().into_owned();
        let add = git(
            repo,
            &["worktree", "add", "--detach", &worktree_arg, base_rev],
        );
        if !add.as_ref().is_ok_and(|out| out.status.success()) {
            cleanup(repo, &worktree, &work_root);
            return Err(RepairError::Git(
                add.map(|out| String::from_utf8_lossy(&out.stderr).into_owned())
                    .unwrap_or_else(|e| e.to_string()),
            ));
        }

        let apply = Command::new("git")
            .current_dir(&worktree)
            .arg("apply")
            .arg("--whitespace=nowarn")
            .arg(&patch_path)
            .output()
            .map_err(|e| RepairError::Io(e.to_string()))?;
        if !apply.status.success() {
            let validation = RepairValidation {
                passed: false,
                changed_paths: Vec::new(),
                protected_violations: Vec::new(),
                tests_passed: false,
                tests_exit_code: None,
                tests_timed_out: false,
                output_excerpt: String::from_utf8_lossy(&apply.stderr).into_owned(),
                reason: "patch did not apply to the base revision".into(),
            };
            self.validation = Some(validation.clone());
            self.state = RepairState::Rejected;
            cleanup(repo, &worktree, &work_root);
            return Ok(validation);
        }

        let status = git(
            &worktree,
            &["status", "--porcelain", "--untracked-files=all"],
        )?;
        let changed_paths = parse_changed_paths(&String::from_utf8_lossy(&status.stdout));
        let protected_violations: Vec<String> = changed_paths
            .iter()
            .filter(|path| {
                policy
                    .protected_paths
                    .iter()
                    .any(|prefix| path.as_str() == prefix || path.starts_with(prefix))
            })
            .cloned()
            .collect();
        if changed_paths.is_empty() || !protected_violations.is_empty() {
            let reason = if changed_paths.is_empty() {
                "patch made no changes".to_owned()
            } else {
                format!(
                    "patch touches protected paths: {}",
                    protected_violations.join(", ")
                )
            };
            let validation = RepairValidation {
                passed: false,
                changed_paths,
                protected_violations,
                tests_passed: false,
                tests_exit_code: None,
                tests_timed_out: false,
                output_excerpt: String::new(),
                reason,
            };
            self.validation = Some(validation.clone());
            self.state = RepairState::Rejected;
            cleanup(repo, &worktree, &work_root);
            return Ok(validation);
        }

        let logs = work_root.join("logs");
        std::fs::create_dir_all(&logs).map_err(|e| RepairError::Io(e.to_string()))?;
        let (tests_passed, tests_exit_code, tests_timed_out, output_excerpt) =
            run_test_command(policy, &worktree, &logs)?;
        cleanup(repo, &worktree, &work_root);
        let reason = if tests_passed {
            "tests passed in isolated worktree".to_owned()
        } else if tests_timed_out {
            "tests timed out".to_owned()
        } else {
            format!("tests failed with exit code {tests_exit_code:?}")
        };
        let validation = RepairValidation {
            passed: tests_passed,
            changed_paths,
            protected_violations,
            tests_passed,
            tests_exit_code,
            tests_timed_out,
            output_excerpt,
            reason,
        };
        self.validation = Some(validation.clone());
        self.state = if tests_passed {
            RepairState::Quarantined
        } else {
            RepairState::Rejected
        };
        Ok(validation)
    }

    /// Record human approval for a validated patch.
    pub fn approve(&mut self, approver: impl Into<String>) -> Result<(), RepairError> {
        let approver = approver.into();
        if approver.trim().is_empty() {
            return Err(RepairError::Policy("approver must not be empty".into()));
        }
        if self.state != RepairState::Quarantined
            || !self.validation.as_ref().is_some_and(|v| v.passed)
        {
            return Err(RepairError::State(
                "only a validated patch can be approved".into(),
            ));
        }
        self.approved_by = Some(approver);
        self.approved_at = Some(Utc::now());
        self.state = RepairState::Approved;
        Ok(())
    }

    /// Promote a validated patch to Deployed, subject to the policy's
    /// approval and autonomous deployment rules.
    pub fn deploy(&mut self, policy: &RepairPolicy) -> Result<(), RepairError> {
        let validated = self.validation.as_ref().is_some_and(|v| v.passed);
        if !validated {
            return Err(RepairError::State(
                "only a validated patch can be deployed".into(),
            ));
        }
        if policy.require_human_approval && self.approved_by.is_none() {
            return Err(RepairError::ApprovalRequired);
        }
        if self.state == RepairState::Quarantined
            && (!policy.allow_auto_deploy || policy.require_human_approval)
        {
            return Err(RepairError::ApprovalRequired);
        }
        if !matches!(self.state, RepairState::Quarantined | RepairState::Approved) {
            return Err(RepairError::State(format!(
                "cannot deploy a patch in state {:?}",
                self.state
            )));
        }
        self.state = RepairState::Deployed;
        self.deployed_at = Some(Utc::now());
        Ok(())
    }

    pub fn rollback(&mut self) -> Result<(), RepairError> {
        if self.state != RepairState::Deployed {
            return Err(RepairError::State(
                "only a deployed patch can be rolled back".into(),
            ));
        }
        self.state = RepairState::RolledBack;
        Ok(())
    }
}
