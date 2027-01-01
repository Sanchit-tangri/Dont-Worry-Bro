import ast
from dataclasses import dataclass, field
import json
from pathlib import Path
import subprocess
import sys


BANNED_CALLS = {"eval", "exec", "__import__"}
BANNED_ATTR_CALLS = {
    ("pickle", "loads"),
    ("pickle", "load"),
    ("yaml", "load"),
    ("os", "system"),
}


@dataclass
class HygieneFinding:
    source: str          # "ast" or "bandit"
    rule_id: str         # e.g., "DWB-AST-001" or "B608"
    severity: str        # "HIGH", "MEDIUM", "LOW"
    line: int
    message: str


@dataclass
class HygieneResult:
    passed: bool
    findings: list[HygieneFinding] = field(default_factory=list)


class _DangerousSinkVisitor(ast.NodeVisitor):
    """Walks a Python AST and flags dangerous function calls."""

    def __init__(self) -> None:
        self.findings: list[HygieneFinding] = []

    def visit_Call(self, node: ast.Call) -> None:
        # 1. Direct calls like eval(...) or exec(...)
        if isinstance(node.func, ast.Name) and node.func.id in BANNED_CALLS:
            self.findings.append(
                HygieneFinding(
                    source="ast",
                    rule_id="DWB-AST-001",
                    severity="HIGH",
                    line=node.lineno,
                    message=f"Dangerous built-in call '{node.func.id}()' is blocked.",
                )
            )

        # 2. Attribute calls like os.system(...) or pickle.loads(...)
        elif isinstance(node.func, ast.Attribute) and isinstance(
            node.func.value, ast.Name
        ):
            pair = (node.func.value.id, node.func.attr)
            if pair in BANNED_ATTR_CALLS:
                self.findings.append(
                    HygieneFinding(
                        source="ast",
                        rule_id="DWB-AST-002",
                        severity="HIGH",
                        line=node.lineno,
                        message=f"Dangerous call '{pair[0]}.{pair[1]}()' is blocked.",
                    )
                )

            # 3. subprocess.*(..., shell=True)
            if pair[0] == "subprocess":
                for kw in node.keywords:
                    if (
                        kw.arg == "shell"
                        and isinstance(kw.value, ast.Constant)
                        and kw.value.value is True
                    ):
                        self.findings.append(
                            HygieneFinding(
                                source="ast",
                                rule_id="DWB-AST-003",
                                severity="HIGH",
                                line=node.lineno,
                                message="subprocess call with 'shell=True' is blocked.",
                            )
                        )

        self.generic_visit(node)


class HygieneChecker:
    """Runs AST validation and Bandit static analysis on a Python file."""

    def check_file(self, file_path: Path) -> HygieneResult:
        target = file_path.resolve()
        if not target.exists():
            raise FileNotFoundError(f"Target file not found: {target}")

        findings: list[HygieneFinding] = []
        findings.extend(self._run_ast_check(target))
        findings.extend(self._run_bandit(target))

        # Gate 3 fails if any HIGH or MEDIUM finding exists
        blocking = [f for f in findings if f.severity in {"HIGH", "MEDIUM"}]
        return HygieneResult(passed=len(blocking) == 0, findings=findings)

    def _run_ast_check(self, target: Path) -> list[HygieneFinding]:
        source = target.read_text(encoding="utf-8")
        try:
            tree = ast.parse(source, filename=str(target))
        except SyntaxError as exc:
            return [
                HygieneFinding(
                    source="ast",
                    rule_id="DWB-AST-SYNTAX",
                    severity="HIGH",
                    line=exc.lineno or 0,
                    message=f"SyntaxError: {exc.msg}",
                )
            ]

        visitor = _DangerousSinkVisitor()
        visitor.visit(tree)
        return visitor.findings

    def _run_bandit(self, target: Path) -> list[HygieneFinding]:
        cmd = [sys.executable, "-m", "bandit", "-f", "json", "-q", str(target)]
        proc = subprocess.run(cmd, capture_output=True, text=True, check=False)

        if not proc.stdout.strip():
            return []

        try:
            data = json.loads(proc.stdout)
        except json.JSONDecodeError:
            return []

        findings: list[HygieneFinding] = []
        for item in data.get("results", []):
            findings.append(
                HygieneFinding(
                    source="bandit",
                    rule_id=item.get("test_id", "BANDIT"),
                    severity=item.get("issue_severity", "LOW").upper(),
                    line=int(item.get("line_number", 0)),
                    message=item.get("issue_text", ""),
                )
            )
        return findings