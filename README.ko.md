# steam-release-doctor

[English](README.md) · [한국어](README.ko.md) · [日本語](README.ja.md) · [简体中文](README.zh-CN.md) · [Español](README.es.md)

스팀 출시 직전 빌드 폴더를 점검하는 CLI입니다. 업로드하려는 폴더를 지정하면
디포에 흔히 섞여 들어가는 기계적인 실수를 정적으로 검사합니다. 남아 있는
`steam_appid.txt`, 빠진 DLL, 디버그 심볼, 비밀 파일, 잘못된 캡슐 규격,
준비되지 않은 AI 고지 초안 같은 것들입니다.

이 도구는 비공식 도구이며 Valve와 제휴하거나 Valve의 보증을 받지 않았습니다.

## 요구 사항

- Python 3.9 이상
- 외부 의존성 없음(Python 표준 라이브러리만 사용)

## 설치와 실행

저장소를 클론해 바로 실행할 수 있습니다.

```bash
python3 steam_release_doctor.py check <build_dir>
```

설치하면 콘솔 명령으로 쓸 수 있습니다.

```bash
pip install .
steam-release-doctor check <build_dir>
```

## 사용법

```text
steam-release-doctor check <build_dir> [options]
steam-release-doctor check-scripts <path> [options]
steam-release-doctor init-config [path]
steam-release-doctor completion bash|zsh|fish
steam-release-doctor --version
```

`check` 옵션:

| 옵션 | 의미 |
| --- | --- |
| `--assets DIR` | `DIR`의 스토어/라이브러리 이미지도 검사(아래 규격 참조) |
| `--assets-profile default\|release` | 이미지 완결성 프로필(기본 `default`); `release`는 Shortcut Icon·App Icon·Event Cover 누락도 오류로 보고(`--assets` 필요) |
| `--ai-disclosure FILE` | AI 고지 초안 파일이 준비됐는지 검사 |
| `--require-ai-disclosure` | AI 고지 초안이 없으면 오류로 처리 |
| `--store-copy FILE` | 스토어 문구 초안 파일 검사(아래 참조) |
| `--cloud-config FILE` | Steam Cloud 설정 초안 파일 검사(아래 참조) |
| `--config FILE` | 설정 파일에서 설정을 읽음(`init-config` 참조) |
| `--format text\|json\|github\|sarif\|html` | 출력 형식(기본값 `text`) |
| `--fail-on error\|warning\|never` | 종료 코드 1이 되는 최소 심각도 |
| `--max-file-mb N` | `N` MB보다 큰 개별 파일에 경고 |
| `--max-total-mb N` | 빌드 전체가 `N` MB보다 크면 경고 |
| `--expect-exe NAME` | 이 이름의 실행 파일이 있어야 함 |
| `--require-steam-api` | Steam API 라이브러리가 있어야 함 |
| `--ignore GLOB` | 이 글로브 패턴과 맞는 경로는 무시 |
| `--duplicates` | 디포 용량을 낭비하는 중복 파일도 보고 |
| `--scripts PATH` | `PATH`의 SteamPipe VDF 스크립트도 검사(아래 참조) |
| `--scan-content` | `--scripts`(또는 `check-scripts`)와 함께: 매핑된 파일 내용을 비밀 패턴으로 검사(선택 기능, 아래 참조) |
| `--baseline FILE` | 기준선 `FILE`에 기록된 기존 발견 사항 억제(아래 참조) |
| `--write-baseline FILE` | 현재 발견 사항을 기준선 JSON으로 `FILE`에 기록 |
| `--output FILE` | 보고서를 표준 출력 대신 `FILE`에 기록(아래 참조) |

`init-config [path]`는 수정해서 `--config`로 다시 넘길 수 있는 설정
템플릿을 씁니다. 설정 키는 `ignore`, `expect_exe`, `max_file_mb`,
`max_total_mb`, `require_steam_api`, `fail_on`, `assets`, `assets_profile`, `ai_disclosure`,
`require_ai_disclosure`, `store_copy`, `cloud_config`, `scripts`, `scan_content`,
`duplicates`입니다.
설정 파일 안의 상대 경로는 설정 파일이 있는 폴더 기준으로 해석하고,
명령줄 옵션이 설정 값보다 우선합니다. `check-scripts`도 `--config`를
받습니다(`scan_content`와 `fail_on` 키가 적용됩니다).
설정 파일에서 켠 불리언 키도 `--no-duplicates`, `--no-scan-content`,
`--no-require-steam-api`, `--no-require-ai-disclosure`로 명령줄에서
끌 수 있습니다.

`completion bash|zsh|fish`는 셸 자동완성 스크립트를 표준 출력으로
내보냅니다. 예: `source <(steam-release-doctor completion bash)`.
명령, 옵션(`-h` 포함), `--format`·`--fail-on` 값, 파일 경로를
자동완성합니다.

### 종료 코드

| 코드 | 의미 |
| --- | --- |
| 0 | `--fail-on` 심각도 이상의 발견 사항 없음 |
| 1 | `--fail-on` 심각도 이상의 발견 사항 있음 |
| 2 | 사용법 또는 입출력 오류(예: 빌드 폴더가 없음) |

## 검사 항목

### 빌드 폴더

- 빌드에 남아 있는 `steam_appid.txt`(오류). Valve 문서는 이 개발용 파일을
  배포하지 말라고 합니다. Steam이 제공하는 App ID를 덮어쓰기 때문입니다.
- 실행 파일이 없거나, `--expect-exe`로 지정한 실행 파일이 없음. 빈 `.app`
  번들은 실행 파일로 인정하지 않으며, `Contents/MacOS` 안에 실행 파일이
  있어야 합니다.
- Steam API 라이브러리 누락(`--require-steam-api` 사용 시), 또는 실행
  파일과 아키텍처 불일치.
- Windows 실행 파일이 가져오는(PE import 테이블) 비시스템 DLL: 빌드 어디에도
  없으면 오류, 실행 파일과 같은 폴더가 아닌 다른 폴더에만 있으면 경고
  (로더 탐색 경로 문제)입니다.
- 가져오는(import) DLL로 추정되는 재배포 패키지(SRD086, 정보, 패키지와
  아키텍처당 1건): VC++ 2005-2022, DirectX June 2010, .NET Framework,
  현대 .NET. 동봉되지 않은 재배포 DLL은 누락 오류 대신 여기서 보고합니다.
  Steamworks의 Redistributables 탭에 패키지를 선언해도 해결되기 때문입니다.
  동봉 복사본과 동봉 설치 파일은 함께 적습니다.
- 약 2GB 이상의 단일 거대 실행 파일(SRD087, 경고)과 setup·installer·
  downloader·bootstrap·patcher·updater 프로그램, `.msi`·`.pkg`·`.dmg`
  같은 설치 패키지 등 외부 설치 프로그램·다운로더 흔적(SRD088, 경고).
  알려진 공통 재배포 설치 파일과 InstallScript가 실행하는 설치 파일은
  제외합니다.
- 디버그 심볼과 Unity의 `*_DoNotShip` /
  `*_BackUpThisFolder_ButDontShipItWithYourGame` 폴더.
- 동봉됐거나 가져오는(import) `MSVCP*D.dll`, `VCRUNTIME*D.dll`,
  `ucrtbased.dll` 같은 디버그 CRT DLL(SRD061, 경고), 짝이 맞지 않는
  Unity `<name>.exe` / `<name>_Data`(SRD062, 경고), macOS가 더 이상
  실행하지 않는 32비트 전용 Mach-O 바이너리(SRD063, 오류).
- `.log`, `.dmp`, `.DS_Store` 같은 개발 잔재 파일.
- FIFO·장치 파일 같은 특수 파일은 열지 않고 경고로 보고한 뒤 건너뜁니다.
- 비밀 파일(`.env`, 개인 키 파일)과 파일 내용 안의 비밀 패턴. 4MiB 이하
  파일은 확장자와 무관하게 검사하되, NUL 바이트를 포함한 바이너리 파일은
  건너뜁니다. 4MiB 초과 파일은 앞뒤 512KiB씩만 검사하고, 부분 검사라는
  사실을 정보로 보고합니다. 일치한 비밀값은 절대 출력하지 않습니다.
- 대용량 개별 파일, 빌드 전체 용량, (`--duplicates` 사용 시) 중복 파일.
- 빈 파일과 빈 폴더.
- 대소문자만 다른 파일명 충돌과 Windows 예약 이름
  (`CON`, `PRN`, `AUX`, `NUL`, `COM1`–`COM9`, `LPT1`–`LPT9`).
- Linux/macOS 바이너리의 실행 권한 비트 누락.
- 개발 빌드나 디버그 빌드로 보이는 파일명.

### 스토어/라이브러리 이미지 (`--assets`)

이미지 파일은 파일명 키워드로 식별합니다: `header`, `small`, `main`,
`vertical`, `library_capsule`, `library_header`, `hero`, `logo`,
`screenshot`. 기대 규격은 Valve Steamworks 문서를 따릅니다(2024년 8월부터
현행 규격이며, 옛 규격은 더 이상 받지 않습니다).

| 자산 | 규격 |
| --- | --- |
| 헤더 캡슐 | 920×430 |
| 스몰 캡슐 | 462×174 |
| 메인 캡슐 | 1232×706 |
| 버티컬 캡슐 | 748×896 |
| 라이브러리 캡슐 | 600×900 |
| 라이브러리 헤더 | 920×430 |
| 라이브러리 히어로 | 3840×1240 |
| 라이브러리 로고 | PNG, 너비 1280px 또는 높이 720px, 투명 배경 |
| 스크린샷 | 최소 5장, 각각 1920×1080 이상, 16:9 |

같은 폴더의 트레일러(파일명에 `trailer` 포함, 또는 `.mp4`/`.mov`/`.wmv`
파일)도 검사합니다(SRD044-SRD053). 트레일러 규칙 대부분은 Valve 권장
사항이라 경고 등급입니다: `.mp4`/`.mov`/`.wmv`가 아닌 컨테이너, 해석할 수
없는 메타데이터, 1920×1080 초과 해상도, 16:9·4:3 외 화면비, 30/60fps
계열 외 프레임레이트, 평균 비트레이트 5,000Kbps 미만, H.264/AAC 외
영상·음성 코덱, 44/44.1/48kHz 외 음성 샘플레이트. 트레일러가 아예
없으면 정보로, 스크린샷 중복은 경고로 보고합니다. WMV/ASF 파일도 내부
규격(해상도·화면비·프레임레이트·비트레이트·코덱·음성 샘플레이트)을
검사합니다.

같은 폴더의 스토어 설명란 자산(파일명에 `description` 포함, 또는
`description/` 하위 폴더 파일)도 검사합니다(SRD054-SRD060). 전부 경고
등급입니다: 지원하지 않는 형식(지원 형식은 PNG·JPG·GIF·WEBP·MP4·WEBM),
권장 가로 1170px 미만 또는 4096px 초과, 개별 이미지 5MB 이상, 12초를
넘는 애니메이션, 스크린샷과 설명란 GIF 합계 15MB 이상, 해석할 수 없는
파일. 설명란 자산이 없으면 이 검사는 건너뜁니다.

같은 폴더의 선택 자산은 있을 때만 검사하므로, 없어도 오류가 아닙니다:
Page Background 1438×810, Bundle Header 707×232, App Icon 184×184 JPG,
Event Cover 800×450, Event Header 1920×622. 있는데 규격이 틀리면
오류(SRD026)이고, JPG가 아닌 App Icon은 경고(SRD032)입니다.

`--assets-profile release`(설정 키 `assets_profile`)를 쓰면 Valve
그래픽 자산 개요에서 Required로 표기된 Shortcut Icon(256×256 또는
512×512 ICO/PNG)·App Icon·Event Cover도 반드시 있어야 하며, 없으면
항상 필수인 캡슐·라이브러리 이미지·스크린샷 5장 이상에 더해
오류(SRD025)입니다. 기본 프로필은 위의 있을 때만 검사하는 동작을
유지하고, Page Background·Bundle Header·Event Header·Mac 아이콘은
두 프로필 모두 선택입니다. 손상됐거나 형식이 잘못된 Shortcut Icon은
있는 것으로 치지 않습니다. `--assets` 없이 `release`를 쓰면 사용
오류입니다.

같은 폴더의 업적 아이콘도 있을 때만 검사합니다(`achievements/` 하위
폴더, 또는 `_ACHIEVED`·`_UNACHIEVED`로 끝나는 파일명). 아이콘이 없으면
아무것도 보고하지 않습니다. 짝 불일치는 SRD072, 개수는 SRD073(요약 정보,
100개 초과 경고, 5,000개 초과 오류), 바이트가 같은 아이콘 재사용은
SRD074, 형식·비정사각형·64px 미만은 SRD075 경고(크기 안내는 정보)이며,
손상된 아이콘은 SRD032를 재사용합니다.

### AI 고지 (`--ai-disclosure`)

Steam의 콘텐츠 설문(Content Survey)은 게임에 Pre-Generated AI 콘텐츠(개발
중 AI 도구로 만들어 게임과 함께 배포되는 콘텐츠)나 Live-Generated AI
콘텐츠(게임 실행 중 AI가 만드는 콘텐츠)가 있는지 묻습니다. 이 도구는 이를
설명하는 고지 초안 파일이 준비됐는지만 검사하며, 설문을 대신 제출하지는
않습니다.

### 스토어 문구 (`--store-copy`)

`--store-copy FILE`은 스토어 문구 초안을 검사합니다(SRD064-SRD071).
라벨 섹션(`Name`, `Short description`, `About`, `Tags`, `Support`)을
쓰세요. 한국어 라벨과 마크다운 제목도 되며, 라벨 없는 본문은 `About`으로
취급합니다. 파일이 없거나 읽을 수 없거나 비어 있으면 오류(SRD064)이고,
나머지는 경고입니다: TODO/TBD 자리표시자(SRD065), 가격·할인 표현
(SRD066), 날짜·출시 표현(SRD067), 설명란 링크·연락처와 연락처 없는
지원란(SRD068), 태그 없음·부족·과다·중복(SRD069), 짧은 설명
없음·과다 길이·마크업·`About` 없음(SRD070), 게임 이름 없음·영어 문구
없음(SRD071). 휴리스틱이라 게임 내 가격이나 스토리 날짜는 오탐일 수
있으니, 확인한 경우는 기준선으로 억제하세요.

고지 섹션(`EULA`, `Third-party account`, `DRM`, `Anti-cheat`,
`Legal lines`; 한국어 라벨도 됩니다)도 검사합니다(SRD082-SRD085):
미결정 고지(전부 없으면 정보, 일부만 없으면 경고), 링크만 있거나
너무 짧거나 법적 고지에 언급된 EULA, 제공자 이름 없는 제3자 계정,
서비스 이름 없는 DRM·안티치트. 빌드에 안티치트·DRM 파일이나
`EULA*.txt`가 있는데 초안이 `none`이라고 하면 그 모순을 경고합니다.

플랫폼·아키텍처·언어 선언(`Platforms`, `Languages`,
`System requirements` 섹션; 한국어 라벨도 됩니다)은 빌드의 실행 파일과
대조합니다(SRD089-SRD091): 선언한 플랫폼에 맞는 실행 파일이 없으면
경고이고(선언하지 않은 플랫폼의 실행 파일은 정보), 64비트·Apple
Silicon·Intel Mac·ARM64 주장을 만족하는 실행 파일이 없으면 경고이며,
알 수 없거나 중복되거나 영어가 빠진 언어 이름은 경고이고 파일명 증거가
없는 선언 언어는 정보입니다.

### Steam Cloud (`--cloud-config`)

`--cloud-config FILE`은 JSON 형식의 Steam Cloud 설정 초안을 검사합니다
(SRD076-SRD081; 설정 키 `cloud_config`). 파일 없음·읽기 불가·형식
오류(SRD076), 용량과 최대 파일 수(SRD077), 루트 경로와 하위 폴더
(SRD078), 파일 패턴(SRD079), OS 제한과 루트 오버라이드(SRD080),
예상 저장 파일(SRD081)을 봅니다. Steamworks 설정을 읽거나 파일을
동기화하지는 않습니다.

### SteamPipe 빌드 스크립트 (`check-scripts`, `--scripts`)

`check-scripts <path>`는 SteamCMD를 실행하기 전에 SteamPipe VDF 빌드
스크립트를 정적으로 검사합니다. `<path>`는 스크립트 파일 하나이거나
`app_build*.vdf` 스크립트가 든 폴더입니다. `check --scripts <path>`는 같은
스크립트 검사를 빌드 폴더 검사와 함께 실행합니다. 출력 형식(`--format`),
`--fail-on`, 종료 코드 계약은 `check`와 같습니다.

- VDF 문법 오류와 중복 키(반복되는 `FileMapping`, `FileExclusion` 등)는
  조용히 버려지지 않고 보존돼 검사됩니다.
- 앱 스크립트와 각 디포 스크립트 사이의 `AppID`, `Depots`, `DepotID`
  정합성.
- `ContentRoot`가 존재해야 합니다. 상대 경로는 스크립트 폴더 기준으로
  해석하고, 디포 단위 `ContentRoot` 재정의도 앱 스크립트 폴더 기준으로
  해석합니다.
- `SetLive`가 `default`이면 오류입니다(기본 브랜치는 스크립트로 라이브
  설정할 수 없음). `Preview`와 `Local` 빌드는 경고를 냅니다.
- `FileMapping` 매칭, `Recursive`, `FileExclusion` 패턴: 아무것도 매칭하지
  않는 매핑과, 어떤 디포에도 매핑되지 않은 `ContentRoot` 아래 파일을
  보고합니다.
- 각 디포의 최종 파일 집합에서 배포하면 안 되는 잔재를 검사합니다:
  `steam_appid.txt`, `*.pdb` 디버그 심볼, 비밀 파일, Unity `*_DoNotShip`
  폴더. 매핑된 개발 잔재(`.log`, `.DS_Store` 등)와 그 밖의 디버그
  심볼(`.ilk`, `.dSYM`, `.debug`)은 경고를 냅니다. 최종 디포 집합에 실행
  파일이 하나도 없어도 경고합니다(콘텐츠 전용 디포라면 정상일 수 있습니다).
- `--scan-content`(선택 기능, 기본 꺼짐)를 켜면 최종 매핑 파일의 내용까지
  비밀 패턴으로 검사합니다. 빌드 폴더 검사와 같은 규칙이라 일치한 비밀 값은
  출력하지 않고, 큰 파일은 일부만 검사하며 그 사실을 정보로 보고합니다.
  `check-scripts --scan-content`와 `check --scripts <path> --scan-content`
  모두에서 쓸 수 있습니다.
- `InstallScript` 파일은 존재해야 하고, 매핑에 포함돼야 하며, `Run Process`
  섹션을 담아야 합니다. `FileProperties` 항목과 알 수 없는 키(오타 의심),
  `app_build_<AppID>` / `depot_build_<DepotID>` 관례를 어긴 스크립트
  파일명도 보고합니다.

예시 스크립트는 `example/steam-scripts/`에 있습니다. 거기 적힌
`1234560`과 `1234561`은 실제 App/Depot ID가 아닌 자리표시자이니 본인
것으로 바꾸세요.

## CI 예시 (GitHub Actions)

```yaml
- name: Check Steam build folder
  run: |
    python3 steam_release_doctor.py check build/windows \
      --assets marketing/steam \
      --ai-disclosure docs/ai-disclosure.md \
      --require-ai-disclosure \
      --format github
```

`--format github`를 쓰면 발견 사항이 GitHub Actions 주석으로 출력되고,
발견 사항이 `--fail-on` 심각도에 닿으면 종료 코드로 작업을 실패시킵니다.

저장소에는 같은 검사를 실행하는 복합(composite) GitHub Action도 들어 있습니다.

```yaml
- name: Check Steam build folder
  uses: sik8h/steam-release-doctor@main
  with:
    build-dir: build/windows
    assets: marketing/steam
    ai-disclosure: docs/ai-disclosure.md
    fail-on: error
    extra-args: --require-ai-disclosure
```

Action 입력:

- `build-dir`(필수): 검사할 빌드 폴더 경로.
- `assets`: 스팀 스토어·라이브러리 아트워크 폴더 경로(선택).
- `ai-disclosure`: AI 고지 선언 파일 경로(선택).
- `fail-on`: 검사를 실패시키는 심각도(`error`, `warning`, `never` 중 하나,
  기본값 `error`).
- `extra-args`: 검사 명령에 덧붙이는 추가 인자. 공백으로 나뉘고 글로브
  패턴은 확장되지 않습니다. 직접 통제하는 값만 넣으세요. 공백이 든 인자는
  여기서 지원하지 않습니다.

## pre-commit

이 저장소는 빌드 폴더에 `steam-release-doctor check`를 실행하는
[pre-commit](https://pre-commit.com/) 훅도 제공합니다.
`.pre-commit-config.yaml`에 추가하세요.

```yaml
repos:
  - repo: https://github.com/sik8h/steam-release-doctor
    rev: <commit-or-tag> # pin to a revision that contains the hook
    hooks:
      - id: steam-release-doctor
        args: [build/windows]
```

훅은 스테이징된 파일명을 받지 않고(`pass_filenames: false`) 커밋할
때마다 실행되므로(`always_run: true`), 빌드 폴더를 `args`에 지정해야
합니다. 다른 `check` 옵션도 함께 넣을 수 있습니다. 예를 들면
`args: [build/windows, --assets, marketing/steam,
--require-ai-disclosure]`와 같습니다. 발견 사항이 `--fail-on` 심각도에
닿으면 훅이 커밋을 실패시킵니다(종료 코드 1). 위의 종료 코드를
참고하세요.

## 기준선, SARIF, HTML 출력

아직 고칠 수 없는 기존 발견 사항이 빌드에 있다면, 한 번 기준선으로
기록해 두세요.

```bash
python3 steam_release_doctor.py check build/windows \
  --write-baseline baseline.json
```

그다음 CI에서 기준선을 넘기면 새 문제만 작업을 실패시킵니다.

```bash
python3 steam_release_doctor.py check build/windows \
  --baseline baseline.json --format github
```

- `--baseline FILE`은 검사 코드와 경로가 기준선 항목과 일치하는 발견
  사항을 억제합니다. 억제된 개수는 항상 표시되며, 조용히 억제되는 것은
  없습니다. 더 이상 어떤 발견 사항과도 일치하지 않는 기준선 항목은
  정보로 보고되므로 정리할 수 있습니다.
- 잘못된 기준선 파일은 오류이며 종료 코드 2로 끝납니다.
- `--format sarif`는 SARIF 2.1.0을 출력합니다. GitHub code scanning에
  업로드하면(예: `github/codeql-action/upload-sarif`) 발견 사항이
  저장소 Security 탭에 나타납니다.
- `--format html`은 외부 자원이 없는 단일 HTML 보고서를 출력합니다.
  요약과 발견 사항 표를 담고, 기준선으로 억제된 항목은 접힌 섹션에
  표시합니다. 긴 경로는 표 안에서 줄바꿈되며, 스크린리더를 위한 열
  범위(scope)와 표 설명(caption)도 포함합니다. `--assets`를 함께 쓰면
  캡슐 미리보기 컨택트시트도 들어갑니다. 자산 슬롯마다 실제 이미지를
  삽입한 카드에 파일명, 실제/요구 규격, 형식, 용량, 상태를 표시하고,
  누락 슬롯은 빈 자리로 보여 줍니다. 스몰 캡슐은 Steam이 자동 생성하는
  184×69·120×45 크기로도 표시하고, 로고는 투명 체커보드 위에 올립니다.
  PNG/JPG만 파일당 5MiB·전체 20MiB까지 삽입하며(스크린샷 최대 10장),
  생략한 자산은 사유를 표시합니다. 슬롯별 대표 이미지를 쓰는 근사
  스토어·라이브러리 모의 화면 7종도 함께 보여 줍니다: 스토어 상단,
  검색·목록 행, 홈 캐러셀, 세일 카드, 라이브러리 그리드, 최근 플레이,
  라이브러리 상세(Hero 위 Logo 겹침·안전 영역 안내). Steam의 정확한
  배치와는 다를 수 있는 근사 화면입니다. 스크린샷 썸네일로 대표 화면을
  바꾸고(최대 5장), 라이브러리 상세에서는 로고 위치 5종과 안전 영역
  켜기/끄기를 고를 수 있으며, Page Background가 있으면 스토어 상단
  배경으로 적용됩니다. 보고서에 원본 아트워크가
  포함되므로 공유할 때 주의하세요.
- `--output FILE`은 어떤 출력 형식이든 보고서를 `FILE`에 기록합니다.
  파일에 쓸 수 없으면 종료 코드 2로 끝납니다.

예를 들어 HTML 보고서를 CI 아티팩트로 저장할 수 있습니다.

```yaml
- name: Save HTML report
  if: always()
  run: |
    python3 steam_release_doctor.py check build/windows \
      --format html --output steam-report.html
- uses: actions/upload-artifact@v4
  if: always()
  with:
    name: steam-release-report
    path: steam-report.html
```

## 안정 계약 (1.x)

1.0.0은 1.x 계열의 안정 인터페이스를 선언합니다.

- 명령 이름, 옵션, 종료 코드(0 통과, 1 findings, 2 사용법/입출력 오류),
  검사 코드(`SRDxxx`), JSON 스키마 키는 1.x 안에서 깨지는 방식으로
  바뀌지 않습니다.
- 새 검사와 새 옵션은 마이너 릴리스에서 추가될 수 있습니다.
- 기존 검사의 심각도가 바뀌는 경우 CHANGELOG에 명시합니다.
- 검사 코드 범위: 빌드 폴더 SRD001-SRD091, SteamPipe 스크립트
  SRD100-SRD147(기준선 코드 SRD140 포함), 검사 코드 총 139종.
  `[$WIN32]` 같은 플랫폼 조건은 로컬에서 평가할 수 없어, 조건부
  항목은 SRD147 info로 보고하고 무조건 적용되는 것으로 취급하지
  않습니다.
- JSON 출력 키: 최상위 `tool`, `version`, `build_dir`, `summary`,
  `findings`, `suppressed_findings`. `summary`는 `files`, `total_bytes`,
  `errors`, `warnings`, `infos`, `suppressed`, 각 finding은 `code`,
  `severity`, `path`, `message`, `hint`를 가집니다. `check-scripts`에서는
  `build_dir` 값이 스크립트 폴더 경로입니다.

## 한계

- 정적 검사만 하며 게임을 실행하지 않습니다.
- DLL 검사는 PE import 테이블을 읽으므로, 런타임에 동적으로 불러오는
  라이브러리는 보지 못합니다.
- 4MiB 초과 파일의 비밀 패턴 검사는 앞뒤 512KiB씩만 보므로, 큰 파일
  중간에 숨은 비밀은 놓칠 수 있습니다.
- 스크립트 검사는 로컬만 봅니다. 디포가 App Admin에 등록됐는지, 패키지에
  포함됐는지, `SetLive` 브랜치가 존재하는지는 로컬에서 확인할 수 없습니다.
- 실제 Windows 컴퓨터에서는 아직 확인하지 못했습니다.
- Valve는 이미지 규격과 설문 문구를 언제든 바꿀 수 있습니다. 제출 전에
  공식 문서를 다시 확인하세요.

## 공식 문서

- 그래픽 자산 개요: https://partner.steamgames.com/doc/store/assets
- 콘텐츠 설문(AI 고지 포함): https://partner.steamgames.com/doc/gettingstarted/contentsurvey
- Steamworks API 개요(`steam_appid.txt` 포함): https://partner.steamgames.com/doc/sdk/api
- Steam에 업로드(SteamPipe 스크립트): https://partner.steamgames.com/doc/sdk/uploading
- 설치 스크립트: https://partner.steamgames.com/doc/sdk/installscripts

## 라이선스

MIT. [LICENSE](LICENSE)를 참조하세요.
