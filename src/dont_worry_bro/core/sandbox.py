from dataclasses import dataclass
from pathlib import Path
import time

import docker
from docker.errors import BuildError, DockerException


@dataclass
class SandboxResult:
    exit_code: int
    logs: str
    duration_ms: int
    timed_out: bool = False


class DockerSandbox:
    """Runs target app tests inside an isolated, network-disabled Docker container."""

    def __init__(self, timeout_seconds: int = 30) -> None:
        self.client = docker.from_env()
        self.timeout_seconds = timeout_seconds

    def build_image(self, app_dir: Path, tag: str) -> str:
        """Build a Docker image from the target app directory."""
        app_path = app_dir.resolve()
        try:
            image, _ = self.client.images.build(
                path=str(app_path),
                tag=tag,
                rm=True,  # Remove intermediate build containers
            )
            return image.id
        except BuildError as exc:
            raise RuntimeError(f"Docker build failed for {app_path}: {exc}") from exc

    def run_pytest(
        self,
        image_tag: str,
        test_file_host_path: Path,
        container_test_path: str,
    ) -> SandboxResult:
        """Run a single pytest file inside a hardened, ephemeral container."""
        host_test = test_file_host_path.resolve()
        if not host_test.exists():
            raise FileNotFoundError(f"Test file not found: {host_test}")

        # Mount the test file as READ-ONLY (:ro) to prevent tampering
        volumes = {
            str(host_test): {
                "bind": container_test_path,
                "mode": "ro",
            }
        }

        container = None
        start = time.perf_counter()
        timed_out = False

        try:
            container = self.client.containers.run(
                image=image_tag,
                command=["pytest", "-v", container_test_path],
                network_mode="none",          # No internet / no reverse shells
                mem_limit="512m",             # Cap memory
                nano_cpus=1_000_000_000,      # Cap at 1 CPU core
                volumes=volumes,
                detach=True,
            )

            try:
                wait_result = container.wait(timeout=self.timeout_seconds)
                exit_code = int(wait_result.get("StatusCode", 1))
            except Exception:
                # Timed out waiting for container to finish
                timed_out = True
                exit_code = 124
                container.kill()

            raw_logs = container.logs(stdout=True, stderr=True)
            logs = raw_logs.decode("utf-8", errors="replace")

        except DockerException as exc:
            raise RuntimeError(f"Docker execution error: {exc}") from exc
        finally:
            if container is not None:
                container.remove(force=True)

        duration_ms = int((time.perf_counter() - start) * 1000)
        return SandboxResult(
            exit_code=exit_code,
            logs=logs,
            duration_ms=duration_ms,
            timed_out=timed_out,
        )