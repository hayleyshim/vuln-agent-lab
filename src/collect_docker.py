"""실습 컨테이너에서 실행 중인 nginx 버전과 HTTP/2 설정을 읽어 자산 목록을 만든다. 사람이 실행한다.

사용: python3 src/collect_docker.py > out/docker-hosts.json
"""
import json
import re
import subprocess

SERVICES = ["lab-web-a", "lab-web-b"]


def docker_exec(container, *command):
    done = subprocess.run(
        ["docker", "exec", container, *command], capture_output=True, text=True, timeout=30
    )
    if done.returncode != 0:
        raise RuntimeError(done.stderr.strip())
    return done.stdout + done.stderr


def collect(container):
    host = {"host": container, "collect_status": "ok", "internet_exposed": False, "note": "", "components": []}
    try:
        version = re.search(r"nginx/([\d.]+)", docker_exec(container, "nginx", "-v")).group(1)
        config = docker_exec(container, "nginx", "-T")
    except (RuntimeError, AttributeError, OSError, subprocess.TimeoutExpired) as error:
        return {**host, "collect_status": "failed", "note": str(error)}
    # 컨테이너는 이미지가 곧 실행 파일이라 설치 버전과 실행 버전이 같다.
    host["components"].append({
        "product": "nginx",
        "running_version": version,
        "installed_version": version,
        "package_source": "upstream",
        "changelog_cves": [],
        "facts": {"http2_enabled": bool(re.search(r"^\s*(http2\s+on|listen\s[^;#]*\bhttp2\b)", config, re.M))},
    })
    return host


if __name__ == "__main__":
    print(json.dumps([collect(name) for name in SERVICES], ensure_ascii=False, indent=2))
