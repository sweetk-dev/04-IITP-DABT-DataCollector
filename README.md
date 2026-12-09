# DataCollector — 장애인 자립생활 지원 학습용 데이터 수집·생성 모듈

장애인 고용·교육·행사 도메인의 비정형 데이터(이미지/텍스트)를 수집하여 표준
CSV 로 정규화하고, 이미지로 내려받아 학습용 데이터셋으로 정리하는 도구입니다.
각 단계는 독립 실행 가능한 CLI 유틸이며, 앞 단계의 출력 파일이 다음 단계의
입력이 되도록 느슨하게 결합됩니다.

```
collect_list.py  ->  downloader.py  ->  label_assist.py  ->  dedup.py  ->  split_manifest.py
 (목록 수집)          (이미지 저장)       (라벨 정규화)        (중복 검사)     (학습셋 분할)
```

## 버전

`v1.4.4` — 설치 패키지 보안 갱신(requests·python-dotenv), 기관 자료실 수집기 3개의 응답 대기 시간 제한, 쓰지 않는 import 정리
(v1.4.3: 기관 자료실 정기 수집: 사이트가 바뀌어 꺼 두었던 수집기 4개(안양시수리장애인종합복지관·수원시장애인가족지원센터·교보교육재단·한국관광공사) 수정·사용, 이미 받은 첨부·사진은 다시 받지 않음)
(v1.4.2: 수집기 오류 화면 캡처를 수집 대상에서 제외, 장소 분류표 1곳 보강)
(v1.4.1: 무장애 여행 사진을 장소별 분류표로 분류(표에 없는 장소는 미분류로 받고 로그에 남김), 경기관광공사 수집기가 사진을 장소명으로 저장하고 이미 받은 사진은 다시 받지 않음)
(v1.4.0: 기관 자료실 정기 수집(`inst_crawl/`) 추가 — 기관별 수집기를 분기마다 돌려 지난번에 없던 첨부 문서·사진만 골라 기간별 목록으로 남김)
(v1.3.0: 주기 실행 이미지 저장 방식 변경 — 같은 사진을 다시 받지 않고 고정 경로에 한 번만 저장, 파일 경로·해시·중복 여부를 DB 에 기록)
(v1.2.1: 크롤 항목 ID 사이트 네임스페이스 분리 + robots 취득 타임아웃 + 다운로드 원자적 저장)
(v1.2.0: 관광 무장애여행 공개 API 수집 + iitp_db 적재 + 주기 실행 자동화 추가)
(v1.1.0: 다중 소스 수집 계층 + 후처리 보강 모듈 3종(label_assist·dedup·split_manifest))

표준 입력 CSV 규격(모든 단계 공통):

- 헤더(대소문자 정확): `No,Type,Title,Img-link`
- 인코딩: UTF-8 (BOM 허용) / 줄바꿈: CRLF·LF 모두 허용
- `Img-link` 는 한 셀에 복수 URL 가능(개행·탭·콤마·세미콜론·공백 구분), `data:image/...;base64,...` Data URL 지원

## 요구 사항

- Python 3.9+
- 외부 의존성은 다운로드 단계에서만 사용: `requests`, `python-dotenv`
  (수집 계층과 보강 모듈 3종은 표준 라이브러리만 사용)

```bash
pip install -r requirements.txt
```

## 환경 설정

`env.sample` 을 `.env` 로 복사하고 값을 채웁니다.

```bash
cp env.sample .env
```

| 변수 | 설명 |
|------|------|
| `LOG_LEVEL` | 로그 레벨 (예: INFO) |
| `ROOT_DIR` | 이미지가 저장될 루트 경로 (하위에 `YYYY-MM-DD/` 생성) |
| `THREADS` | 병렬 다운로드 스레드 수 (예: 8) |
| `URL_CSV_PATH` | 입력 CSV 의 전체 경로 |
| `HEAD_CHECK` / `VERIFY_SSL` / `REQUEST_HEADERS_JSON` | 다운로드 옵션 (선택) |
| `SOURCE` | 수집 계층 기본 소스 키 (CLI `--source` 가 우선) |
| `SPLIT_RATIO` / `SPLIT_SEED` | 분할 비율·시드 (선택, split_manifest) |

## 1) 목록 수집 — `collect_list.py`

소스 어댑터를 선택해 표준 `No,Type,Title,Img-link` CSV 를 생성합니다.
소스 선택 우선순위: `--source` > `SOURCE` 환경변수 > 기본값(`SAMPLE`).

```bash
# 등록된 소스 확인
python collect_list.py --list-sources

# 참조 어댑터(SAMPLE): 내장 목 데이터로 즉시 동작
python collect_list.py --source SAMPLE --out out/collected.csv

# 참조 어댑터(SAMPLE): 로컬 파일 정규화
python collect_list.py --source SAMPLE --input insample/sample_t2.csv --out out/collected.csv
```

소스 어댑터 구조(`collectors/`):

- `SAMPLE` (`FileImportCollector`) — 로컬 파일/목 데이터를 표준 CSV 로 정규화하는 참조 어댑터.
- `CRAWL` (`WebCrawlCollector`) — 외부 공개 사이트를 **시드 목록 설정**으로 방문해 제목·이미지 주소를 추출하는 크롤러. robots.txt 준수·호출 간격(rate limit)·User-Agent 명시·도메인 허용목록을 기본 적용.
- `API` (`ApiListCollector`) — 한국관광공사 **무장애여행 공개 API**(공공데이터포털)로 무장애 관광지·편의시설 정보와 이미지를 수집. 서비스키는 환경변수 `TOUR_API_KEY` 로만 읽습니다.
- `DB` — 파트너 DB 연계 자리표시자(접속정보 필요, `collectors/stubs.py`).

신규 소스 추가 = `BaseListCollector` 를 상속한 어댑터 1개 + `collectors/registry.py` 에 항목 1줄. 기존 코드는 수정하지 않습니다.

### 외부 사이트 크롤링(CRAWL)

대상 사이트는 JSON 설정 파일로 지정합니다(`insample/crawl_sites.sample.json` 참고). 각 항목은
`seeds`(시작 URL 목록)와 선택적으로 `type`(분류 힌트), `link_pattern`(목록 페이지에서 따라갈 상세 링크 정규식),
`max_items`, `allow_domains` 를 가집니다. `link_pattern` 이 없으면 시드 페이지 자체에서 추출합니다.

```bash
python collect_list.py --source CRAWL --config insample/crawl_sites.sample.json \
    --delay 1.0 --out out/collected.csv
```

> 외부 사이트 수집 시에는 대상 사이트의 robots.txt·이용약관·저작권을 먼저 확인하세요.
> 호출 간격(`--delay` 또는 `CRAWL_DELAY`)은 1초 이상을 권장합니다. 실제 대상 주소는 설정 파일/`.env` 로
> 분리해 두는 것을 권장합니다.

### 공개 API(API) — 관광 무장애여행

공공데이터포털 한국관광공사 무장애여행 OpenAPI 로 수집합니다. 서비스키는 코드에 두지 않고
환경변수 `TOUR_API_KEY`(`.env`) 로만 읽습니다. 엔드포인트 버전은 `TOUR_API_BASE` 로 교체 가능합니다.

```bash
# .env 에 TOUR_API_KEY 설정 후
python collect_list.py --source API --limit 500 --out out/collected.csv
# 지역/유형 필터, 상세 이미지 추가:
python collect_list.py --source API --area 1 --content-type 12 --with-images --limit 200 --out out/collected.csv
```

> 공개 API(라이선스 명확)를 통한 수집이므로 외부 사이트 크롤링 대비 권리 부담이 적습니다.

## 2) 이미지 다운로드 — `downloader.py`

표준 CSV 의 `Img-link` 를 병렬로 내려받아 `ROOT_DIR/YYYY-MM-DD/` 에 저장합니다.

```bash
python downloader.py
```

- 파일명: `No.Type-Title_ yyyy_mm_dd_hh_mm.<ext>` (Windows 안전 정규화)
- 확장자 없는 URL 은 `Content-Type` 헤더로 판별
- 실패행은 입력 CSV 옆에 `<csv_basename>_errorRow.csv` 로 기록
- 실패 사유 집계: `python analyze_errors.py <...>_errorRow.csv`

## 3) 라벨 정규화 — `label_assist.py`

수기 `Type` 의 표기 편차를 고정 카테고리 체계로 정규화·검증하고, 분류 결과가
기존 `Type` 과 다르면 검토 플래그(`needs_review`)를 답니다. 카테고리별 분포
통계도 산출합니다.

```bash
python label_assist.py out/collected.csv --out-dir out
```

출력: `*_labeled.csv`(원본 + `inferred_category`, `domain`, `match_confidence`, `needs_review`), `*_label_stats.csv` / `*_label_stats.json`.

카테고리 체계(1단계 고용 + 2단계 문화·관광 확대 대비):

- 고용: 일자리/채용, 교육, 행사, 직무/생산품
- 문화·관광: 무장애 관광지, 편의시설, 이동시설/이동경로, 숙박/음식 접근성
- 기타/미분류(룰 미스 시 `needs_review`)

## 4) 중복 이미지 검사 — `dedup.py`

내용 기반 해시로 진짜 중복을 식별합니다(파일명이 달라도 내용이 같으면 중복).
빠른 MD5 로 후보를 묶고 동일 MD5 만 SHA256 으로 재확인합니다. 기본은 리포트만
생성하고, `--apply` 옵션을 줄 때만 실제 삭제합니다.

```bash
python dedup.py ROOT_DIR/2025-08-14 --out out/dedup_report.csv      # 리포트만
python dedup.py ROOT_DIR/2025-08-14 --out out/dedup_report.csv --apply  # 실제 삭제
```

## 5) 데이터셋 분할 매니페스트 — `split_manifest.py`

라벨드 CSV(또는 이미지 디렉토리)를 카테고리별로 층화하여 train/val/test 로
분할합니다. 시드를 고정·기록하여 재현 가능합니다.

```bash
python split_manifest.py out/collected_labeled.csv --ratio 8:1:1 --seed 42 --out-dir out
```

출력: `dataset_manifest.csv` / `dataset_manifest.json`(경로·카테고리·split + 분할별·카테고리별 요약).

## 6) iitp_db 적재 — `load_to_db.py` / `db_sink.py`

수집·정제 결과를 관계형 DB(iitp_db)의 비정형 이미지 데이터셋 테이블
(`dis_unst_collect_item` / `dis_unst_collect_img`)에 적재합니다. 접속정보는
환경변수(`DB_HOST`/`DB_PORT`/`DB_NAME`/`DB_USER`/`DB_PASSWORD`, `.env`)로만 읽습니다.

```bash
python load_to_db.py out/collected_labeled.csv --ext-sys TOUR_BF_API
```

- 출처 코드(`--ext-sys`): `TOUR_BF_API` / `ABLEJOB` / `WEB_CRAWL`
- UNIQUE 제약 기반 idempotent upsert(재실행 시 중복 없음)
- DB 적재에는 `psycopg2-binary` 가 필요합니다(`requirements.txt` 포함, 드라이버 미설치 시 import/테스트는 정상).

## 7) 주기 실행 자동화 — `run_pipeline.py` / `scheduler.py`

전체 흐름(collect → label → DB 적재 → 다운로드)을 한 번에 실행하거나 주기적으로 돌립니다.
설정은 모두 환경변수(`.env`)로 주입합니다.

`--download --to-db` 로 함께 실행하면 이미지는 `image_store.py` 가 DB 의 사진 행을 기준으로 받습니다(v1.3.0).

- 저장 경로: `ROOT_DIR/<출처코드>/<원본번호>_<순번>.<확장자>` — 같은 사진은 언제 받아도 같은 경로입니다.
- 이미 받은 사진(`download_yn='Y'` 이고 파일이 있음)은 다시 받지 않습니다. 파일이 사라졌으면 다시 받습니다.
- 받은 결과는 `dis_unst_collect_img` 의 `local_path`·`file_ext`·`download_yn`·`download_err` 에,
  내용 해시는 `md5_hash`·`sha256_hash` 에 기록합니다. 내용이 같은 사진은 `dup_yn='Y'`·`dup_of_img_id` 로 표시하고
  사본 파일은 남기지 않습니다(앞 사진 파일을 가리킵니다).
- `--to-db` 없이 `--download` 만 주면 예전처럼 `downloader.py` 로 `ROOT_DIR/YYYY-MM-DD/` 에 받습니다.

v1.2.x 까지 날짜 폴더에 쌓인 다운로드는 한 번 정리합니다. 기본은 미리 보기이며, 사본은 지우지 않고 보관 폴더로 옮깁니다.

```bash
python scripts/migrate_dated_downloads.py --root downloads --ext-sys TOUR_BF_API --quarantine _dup_quarantine          # 미리 보기
python scripts/migrate_dated_downloads.py --root downloads --ext-sys TOUR_BF_API --quarantine _dup_quarantine --apply  # 실행
```

```bash
# 1회 실행
python run_pipeline.py --source API --ext-sys TOUR_BF_API --limit 500 --download --to-db --out-dir out

# 주기 실행(cron 스케줄, APScheduler) / 즉시 1회
python scheduler.py            # SCHED_CRON 스케줄대로
python scheduler.py --now      # 즉시 1회
```

> 배포 환경 구성(서비스 등록·스케줄·접속정보)은 운영 환경의 `.env` 와 내부 배포 가이드를 따릅니다(공개 저장소에 포함하지 않음).

## 8) 기관 자료실 정기 수집 — `inst_crawl/`

복지관·가족지원센터·체육회·공공기관 자료실의 첨부 문서와 무장애 여행 사진을 기관별 수집기로 받아,
내용 해시로 지난번에 없던 파일만 골라 `out/inst/<분기>/manifest.csv` 로 남깁니다. 자세한 내용은 `inst_crawl/README.md`.

```bash
pip install -r inst_crawl/requirements.txt
scripts/run_inst_crawl.sh                      # 분기 정기 실행
python -m inst_crawl.runner --no-run           # 받아 둔 파일만 다시 정리
```

## 테스트

표준 라이브러리 `unittest` 기반입니다(추가 의존성 없음).

```bash
python -m unittest discover -s tests
```

## 입력 데이터 규격 주의

- 파일은 `.csv` 여야 합니다.
- 헤더는 정확히 `No,Type,Title,Img-link` (대소문자 구분).
- 인코딩은 UTF-8 (BOM 허용).

## 라이선스

이 프로젝트는 MIT 라이선스로 배포됩니다. 전문은 [LICENSE](LICENSE) 파일을 참고하십시오.

본 연구는 정부(과학기술정보통신부)의 재원으로 정보통신기획평가원의 지원을 받아 수행된 연구입니다.
(연구개발과제번호 RS-2024-003976, 데이터 기반 장애인 데이터 탐색·활용 해결기술 개발)
