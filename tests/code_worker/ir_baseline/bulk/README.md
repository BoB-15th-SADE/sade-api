# 공개 저장소 대량 비교 (8단계 대체)

2주 운영 관찰을 대신해, 처음 보는 GitHub 공개 저장소 30개를 언어별 출력 플래그를 끈 스캔과 켠 스캔으로 비교했다. 정답은 쓰지 않았다.

- 저장소·라이선스·스캔한 커밋: [repos.md](repos.md)
- 저장소별 표(경로·연결 수, 차이 분류, 시간·메모리): [results.md](results.md)
- BookStack 재측정: [bookstack_rerun.md](bookstack_rerun.md)
- 비교한 SADE 커밋: `40016d19ac6824edee107525e7ef6b66886b8fe9`. 그 뒤 출력 코드 변경은 6b9c47b(이름·API 일치 연결을 candidate로) 하나이며, 이 표의 저장소에서는 고쳐 쓴 연결선이 없어 결과에 영향이 없다.

## 통과 조건과 결과

| 조건 | 결과 |
|---|---|
| 모든 차이가 EXPECTED_CHANGES에 있음 | 예. Spring S1 종류(버려지던 호출, `HTTP_CLIENT_UNRESOLVED`) 5건과 그 이슈 5건뿐 |
| 스캔 실패·예외 0 | 0 |
| unknown/none_declared → anonymous 0 | 0 |
| 시간 +15% 이하 | 최대 Node +5.2%, Spring +2.2%(BookStack 재측정; 첫 측정 +15.2%), PHP +13.8% |
| 메모리 +20% 이하 | 최대 +1.2% |

BookStack(Spring 코드 없음)의 첫 측정 Spring +15.2%는 측정 잡음으로 보고 재측정 값으로 통과 처리했다(사용자 결정, 2026-12-06).

## 범위

서비스 연결 55건은 모두 nashtech-garage/yas 한 저장소에서 나왔고, 연결이 바뀌는 차이(EXPECTED_CHANGES의 고쳐 쓰기 종류)는 30개 중 한 번도 나오지 않았다. 연결 검증은 개발용 표본, 2차 판정용 표본(호출 34건), yas(연결 55건)로 확인한 것으로 한다(사용자 결정, 2026-12-06).

옛 경로 삭제 브랜치(PR 2)도 같은 30개에서 이 브랜치와 출력이 바이트 단위로 같았다.
