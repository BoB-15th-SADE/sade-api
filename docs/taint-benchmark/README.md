# 개인정보 흐름 벤치마크 재현

두 공개 데이터셋의 입력과 출력을 SADE가 인식하는 웹 요청 필드와 로그로 변환한다. DataFlowBench의 6개 언어별 core 사례 35쌍과 SecuriBench Micro의 서블릿 95개에 있는 출력 위치 140개를 채점한다. 원본 애플리케이션은 실행하지 않는다. 이 결과는 변환본에서의 정적 분석 진단에 한정되며 공식 벤치마크 점수와 실제 서비스 탐지율을 의미하지 않는다.

## 입력 준비

저장소 루트에서 Python 3.12와 코드 워커 의존성이 설치된 환경을 사용한다. 아래 예시는 macOS와 Linux용이다. 공개 원본은 저장소 밖에 내려받고, 새 디렉터리에 필요한 파일만 복사한다. 같은 버전의 원본이 이미 있으면 마지막 명령에 두 소스 루트를 전달해도 된다.

~~~sh
set -eu
uv sync --frozen --all-packages
bench=$(mktemp -d)
echo "$bench"
dfb=ba5ce6b8ca214d5c8dae8a4a605d2a5ec4e2b69e
sbm=6a5a72488ea830d99f9464fc1f0562c4f864214b
curl -fL --retry 3 "https://codeload.github.com/BrokkAi/dataflowbench/tar.gz/$dfb" -o "$bench/dfb.tar.gz"
curl -fL --retry 3 "https://codeload.github.com/too4words/securibench-micro/tar.gz/$sbm" -o "$bench/sbm.tar.gz"
mkdir "$bench/dfb" "$bench/sbm"
tar -xzf "$bench/dfb.tar.gz" -C "$bench/dfb" --strip-components=1
tar -xzf "$bench/sbm.tar.gz" -C "$bench/sbm" --strip-components=1
uv run python docs/taint-benchmark/prepare.py "$bench/dfb" "$bench/sbm" "$bench/input"
~~~

입력 디렉터리에 원본과 라이선스가 들어 있는 `sources/`, 1,199개 파일의 SHA-256을 담은 `inputs.json`, 변환과 검증에 쓰는 `evaluate.py`와 `audit.py`가 생성된다. 두 스크립트는 이전 측정에서 사용한 파일을 그대로 보존했다. 준비 도구와 채점기는 세 파일의 바이트를 [고정된 해시](../../apps/code-worker/src/sade_code_worker/devtools/taint_score.py)와 대조한다. 불일치가 발생하면 먼저 원본 버전과 줄바꿈을 확인한다. 준비된 입력은 이후 측정에서 재사용한다.

## 실행과 비교

코드 워커와 sade-common에 커밋되지 않은 변경이 없는 상태에서 실행한다. 각 실행은 새 출력 디렉터리를 사용한다. 같은 셸에서 다음 두 명령을 실행하면 반복 측정이 된다. 서로 다른 구현을 비교하려면 두 실행 사이에 평가할 커밋으로 전환한다.

~~~sh
uv run python -m sade_code_worker.devtools.taint_score "$bench/input" "$bench/before"
uv run python -m sade_code_worker.devtools.taint_score "$bench/input" "$bench/after" --previous "$bench/before"
cat "$bench/after/stage.json"
cat "$bench/after/changes.json"
~~~

- `results.csv`는 원본 표식, 로그 경보, 완료 여부와 사유를 보존한다. `U`는 미완료다. 경보가 없더라도 미완료를 정상 판정으로 집계하지 않는다.
- `summary.csv`의 정밀도·재현율·F1과 `stage.json`의 정답 수는 완료된 범위에 한정된다. 정확도는 정답 수를 완료 수로 나눠 계산한다. 완료율도 함께 비교한다.
- `controls.csv`는 email을 phone으로 바꾼 515개 입력의 상태와 로그 위치를 대조한다. `scans.json`은 원본 및 변환 입력 해시와 API별 실제 분석 결과를 담는다.
- `changes.json`은 같은 표본의 완료 여부 또는 경보가 바뀐 행을 보여 준다. 배열의 이동·복사 등 표본에 없는 동작은 별도 회귀 테스트에서도 확인한다.

~~~sh
SADE_GOLDEN=check PYTHONHASHSEED=0 uv run python -m pytest -q tests/code_worker/test_taint_index_updates.py
~~~
