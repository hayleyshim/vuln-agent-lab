# Java4Shell (실습용 요약)

출처: https://adoptium.net/news/2026/11/temurin-november-2026-cspu-java4shell
실습을 위해 공개 자료를 짧게 다시 쓴 글이다. 실제 대응에는 사용하는 JDK 벤더의 공지를 본다.

- CVE-2026-114938: x64용 OpenJDK 17 이상의 Base64 처리에 있는 결함이다.
- AVX-512 VBMI 명령을 지원하는 CPU에서 해당한다.
- Temurin 수정 버전은 17.0.21.1, 21.0.13.1, 25.0.5.1, 27.0.1.1이다.
- JDK 11과 JDK 8은 영향을 받지 않는다.
- 바로 업데이트할 수 없으면 -XX:-UseBASE64Intrinsics 옵션으로 해당 코드 경로를 끌 수 있다.
- 새 JDK를 설치해도 실행 중인 JVM은 재시작해야 바뀐다.
