# Brotli2Shell: Node.js (실습용 요약)

출처: https://nodejs.org/en/blog/vulnerability/october-2026-security-releases
실습을 위해 공개 자료를 짧게 다시 쓴 글이다. 실제 대응에는 Node.js 공지를 본다.

- CVE-2026-111497: Node.js의 Brotli 디코더에서 범위 밖 쓰기가 일어날 수 있다.
- 영향을 받는 계열은 22.x, 24.x, 26.x이다.
- 보안 릴리스는 22.23.4, 24.22.1, 26.12.1이다.
- 업데이트 전에는 신뢰할 수 없는 Brotli 입력을 풀지 않는다.
- Node.js 20은 지원이 끝나 수정 버전이 나오지 않는다.
- 업데이트한 뒤 실행 중인 Node.js 프로세스를 재시작한다.
