# vuln-agent-lab

취약점 공지를 에이전트가 읽고, 코드가 서버별로 판정하고, 사람이 조치를 승인하는 과정을 연습하는 저장소입니다.
서버 이름과 자산은 모두 가상이고, 공지는 공개 자료를 짧게 다시 쓴 실습용 글입니다.

```
공지 → analyze.py (LLM, 도구 없음) → check_spec.py (인용 대조) → judge.py (판정) → PR → 사람 승인
```

## 준비

macOS(Apple Silicon 또는 Intel), Python 3.10 이상(`brew install python`), Claude Code 로그인, Docker Desktop(12/27 실습용). 추가 Python 패키지는 없습니다.

```bash
python3 -m unittest discover -s tests          # LLM 없이 코드만 확인
python3 src/analyze.py advisories/nginx2root.md
python3 src/judge.py specs/nginx2root.json
python3 evals/run.py --runs 3 --label baseline # Claude를 9번 호출
```

`LAB_MODEL=sonnet`처럼 환경 변수로 모델을 바꿀 수 있습니다.

## 판정 값

| 값 | 뜻 |
|---|---|
| 양호 | 수정 버전 이상으로 실행 중이거나, 영향 없는 계열이거나, 배포판 백포트가 확인됨 |
| 임시조치 | 임시조치가 적용됨. 패치는 아직 필요 |
| 재시작필요 | 설치는 수정 버전인데 이전 버전이 실행 중 |
| 미조치 | 조치가 필요함 |
| 확인필요 | 자동으로 판정할 수 없음 |
| 수집실패 | 서버에서 값을 읽지 못함 |
| 해당없음 | 그 제품이 실행 중이 아님 |

## Docker 실습 (사람이 실행)

```bash
mkdir -p out
docker compose -f docker/compose.yaml up -d
python3 src/collect_docker.py > out/docker-hosts.json
python3 src/judge.py specs/nginx2root.json out/docker-hosts.json
docker compose -f docker/compose.yaml down
```

취약한 버전의 nginx를 일부러 띄웁니다. `127.0.0.1` 바인딩을 지우지 마세요.

## 공개하지 않는 것

회사 자료, 고객 정보, 실제 서버 목록은 `private/`에 두거나 아예 넣지 않습니다. `private/`는 Git에서 제외됩니다.
