import shutil
import subprocess

from models.artifacts import CommandResult


def collect_sudo() -> CommandResult:
    command = ["sudo", "-n", "-l"]
    if shutil.which("sudo") is None:
        return CommandResult(command=command, stdout="", stderr="sudo not found", return_code=-1)
    try:
        result = subprocess.run(command, capture_output=True, text=True, timeout=5)
        stdout = result.stdout if result.stdout is not None else ""
        stderr = result.stderr if result.stderr is not None else ""
        return CommandResult(command=command, stdout=stdout, stderr=stderr, return_code=result.returncode)
    except subprocess.TimeoutExpired as e:
        stdout = e.stdout if e.stdout is not None else ""
        stderr = e.stderr if e.stderr is not None else ""
        return CommandResult(command=command, stdout=stdout, stderr=stderr, return_code=124)
    except Exception as e:
        return CommandResult(command=command, stdout="", stderr=str(e), return_code=-1)
