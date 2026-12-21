# steam-release-doctor

[English](README.md) · [한국어](README.ko.md) · [日本語](README.ja.md) · [简体中文](README.zh-CN.md) · [Español](README.es.md)

Steam リリース直前のビルドフォルダーを点検する CLI です。アップロード
しようとしているフォルダーを指定すると、デポに混入しがちな機械的なミスを
静的に検査します。残ったままの `steam_appid.txt`、不足している DLL、
デバッグシンボル、秘密ファイル、間違ったカプセルサイズ、未準備の AI
開示ドラフトなどです。

本ツールは非公式であり、Valve と提携しておらず、Valve の保証も受けて
いません。

## 動作要件

- Python 3.9 以降
- 外部依存なし（Python 標準ライブラリのみ）

## インストールと実行

リポジトリをクローンして直接実行できます。

```bash
python3 steam_release_doctor.py check <build_dir>
```

インストールすればコンソールコマンドとして使えます。

```bash
pip install .
steam-release-doctor check <build_dir>
```

## 使い方

```text
steam-release-doctor check <build_dir> [options]
steam-release-doctor check-scripts <path> [options]
steam-release-doctor init-config [path]
steam-release-doctor completion bash|zsh|fish
steam-release-doctor --version
```

`check` のオプション:

| オプション | 意味 |
| --- | --- |
| `--assets DIR` | `DIR` 内のストア／ライブラリ画像も検査（下記のサイズ参照） |
| `--assets-profile default\|release` | 画像の完全性プロファイル（既定 `default`）。`release` は Shortcut Icon・App Icon・Event Cover の欠落もエラーとして報告（`--assets` 必須） |
| `--ai-disclosure FILE` | AI 開示ドラフトファイルが準備できているか検査 |
| `--require-ai-disclosure` | AI 開示ドラフトがない場合をエラーにする |
| `--store-copy FILE` | ストア文案ドラフトファイルを検査（下記参照） |
| `--cloud-config FILE` | Steam Cloud 設定ドラフトファイルを検査（下記参照） |
| `--config FILE` | 設定ファイルから設定を読む（`init-config` 参照） |
| `--format text\|json\|github\|sarif\|html` | 出力形式（デフォルト `text`） |
| `--fail-on error\|warning\|never` | 終了コード 1 になる最小の重大度 |
| `--max-file-mb N` | `N` MB より大きい個別ファイルに警告 |
| `--max-total-mb N` | ビルド全体が `N` MB より大きい場合に警告 |
| `--expect-exe NAME` | この名前の実行ファイルが必須 |
| `--require-steam-api` | Steam API ライブラリが必須 |
| `--ignore GLOB` | この glob パターンに一致するパスを無視 |
| `--duplicates` | デポ容量を浪費する重複ファイルも報告 |
| `--scripts PATH` | `PATH` の SteamPipe VDF スクリプトも検査（下記参照） |
| `--scan-content` | `--scripts`（または `check-scripts`）と併用: マッピングされたファイルの内容を秘密パターンで検査（オプトイン、下記参照） |
| `--baseline FILE` | ベースライン `FILE` に記録された既知の検出を抑制（下記参照） |
| `--write-baseline FILE` | 現在の検出をベースライン JSON として `FILE` に記録 |
| `--output FILE` | レポートを標準出力ではなく `FILE` に書き出す（下記参照） |

`init-config [path]` は、編集して `--config` で渡せる設定テンプレートを
書き出します。設定キーは `ignore`、`expect_exe`、`max_file_mb`、
`max_total_mb`、`require_steam_api`、`fail_on`、`assets`、`assets_profile`、`ai_disclosure`、
`require_ai_disclosure`、`store_copy`, `cloud_config`、`scripts`、`scan_content`、
`duplicates` です。
設定ファイル内の相対パスは設定ファイルのあるフォルダーを基準に解決され、
コマンドラインオプションが設定値より優先されます。`check-scripts` も
`--config` を受け付けます（`scan_content` と `fail_on` キーが適用されます）。
設定ファイルで有効にしたブール値キーも、`--no-duplicates`、
`--no-scan-content`、`--no-require-steam-api`、
`--no-require-ai-disclosure` でコマンドラインから無効にできます。

`completion bash|zsh|fish` はシェル補完スクリプトを標準出力に出力します。
例: `source <(steam-release-doctor completion bash)`。コマンド、
オプション（`-h` を含む）、`--format`・`--fail-on` の値、ファイル
パスを補完します。

### 終了コード

| コード | 意味 |
| --- | --- |
| 0 | `--fail-on` の重大度以上の検出なし |
| 1 | `--fail-on` の重大度以上の検出あり |
| 2 | 使用方法または入出力のエラー（例: ビルドフォルダーが存在しない） |

## 検査項目

### ビルドフォルダー

- ビルドに残った `steam_appid.txt`（エラー）。Valve のドキュメントは、
  この開発用ファイルを配布しないよう求めています。Steam が提供する
  App ID を上書きするためです。
- 実行ファイルがない、または `--expect-exe` で指定した実行ファイルがない。
  空の `.app` バンドルは実行ファイルとして認められず、`Contents/MacOS`
  内に実行ファイルが必要です。
- Steam API ライブラリの不足（`--require-steam-api` 使用時）、または
  実行ファイルとのアーキテクチャ不一致。
- Windows 実行ファイルがインポートする（PE インポートテーブル）非システム
  DLL：ビルド内のどこにもなければエラー、実行ファイルとは別のフォルダーに
  のみ存在する場合は警告（ローダーの検索パスの問題）です。
- インポートから推定される再配布パッケージ（SRD086、情報、パッケージと
  アーキテクチャごとに 1 件）: VC++ 2005-2022、DirectX June 2010、
  .NET Framework、モダン .NET。同梱されていない再配布 DLL は欠落エラー
  ではなくここで報告します。Steamworks の Redistributables タブで
  パッケージを宣言しても解決するためです。同梱コピーと同梱インストーラーも
  記載します。
- 約 2GB 以上の単一の巨大な実行ファイル（SRD087、警告）と、setup、
  installer、downloader、bootstrap、patcher、updater プログラムや
  `.msi`、`.pkg`、`.dmg` などのインストールパッケージといった外部
  インストーラー／ダウンローダーの痕跡（SRD088、警告）。既知の共通
  再配布インストーラーと InstallScript が実行するインストーラーは除外
  します。
- デバッグシンボルと Unity の `*_DoNotShip` /
  `*_BackUpThisFolder_ButDontShipItWithYourGame` フォルダー。
- 同梱またはインポートされる `MSVCP*D.dll`、`VCRUNTIME*D.dll`、
  `ucrtbased.dll` などのデバッグ CRT DLL（SRD061、警告）、対応が
  取れていない Unity の `<name>.exe` / `<name>_Data`（SRD062、警告）、
  macOS で実行できなくなった 32 ビット専用 Mach-O バイナリ
  （SRD063、エラー）。
- `.log`、`.dmp`、`.DS_Store` などの開発残骸ファイル。
- FIFO やデバイスファイルなどの特殊ファイルは、開かずに警告として報告し、
  スキップします。
- 秘密ファイル（`.env`、秘密鍵ファイル）とファイル内容内の秘密パターン。
  4 MiB 以下のファイルは拡張子を問わず検査しますが、NUL バイトを含む
  バイナリファイルはスキップします。4 MiB を超えるファイルは先頭と末尾の
  各 512 KiB のみを検査し、部分検査であることを情報として報告します。
  一致した秘密の値は決して出力しません。
- 大きすぎる個別ファイル、ビルド全体のサイズ、（`--duplicates` 使用時）
  重複ファイル。
- 空のファイルと空のフォルダー。
- 大文字小文字だけが異なるファイル名の衝突と Windows の予約名
  （`CON`、`PRN`、`AUX`、`NUL`、`COM1`–`COM9`、`LPT1`–`LPT9`）。
- Linux/macOS バイナリの実行権限ビット不足。
- 開発ビルドやデバッグビルドに見えるファイル名。

### ストア／ライブラリ画像（`--assets`）

画像ファイルはファイル名のキーワードで識別します: `header`、`small`、
`main`、`vertical`、`library_capsule`、`library_header`、`hero`、
`logo`、`screenshot`。期待サイズは Valve の Steamworks ドキュメントに
従います（2024 年 8 月から現行サイズで、古いサイズは受け付けられません）。

| アセット | サイズ |
| --- | --- |
| ヘッダーカプセル | 920×430 |
| スモールカプセル | 462×174 |
| メインカプセル | 1232×706 |
| バーティカルカプセル | 748×896 |
| ライブラリカプセル | 600×900 |
| ライブラリヘッダー | 920×430 |
| ライブラリヒーロー | 3840×1240 |
| ライブラリロゴ | PNG、幅 1280px または高さ 720px、透過あり |
| スクリーンショット | 最低 5 枚、各 1920×1080 以上、16:9 |

同じフォルダーのトレーラー（ファイル名に `trailer` を含むもの、または
`.mp4`/`.mov`/`.wmv` ファイル）も検査します（SRD044-SRD053）。トレーラー
の規則の多くは Valve の推奨事項のため警告レベルです:
`.mp4`/`.mov`/`.wmv` 以外のコンテナ、解析できないメタデータ、
1920×1080 を超える解像度、16:9・4:3 以外のアスペクト比、30/60fps 系
以外のフレームレート、平均ビットレート 5,000Kbps 未満、H.264/AAC 以外
の映像・音声コーデック、44/44.1/48kHz 以外の音声サンプルレート。
トレーラーがまったくない場合は情報として、スクリーンショットの重複は
警告として報告します。WMV/ASF ファイルも内部仕様（解像度、アスペクト
比、フレームレート、ビットレート、コーデック、音声サンプルレート）を
検査します。

同じフォルダーのストア説明欄アセット（ファイル名に `description` を
含むもの、または `description/` サブフォルダーのファイル）も検査します
（SRD054-SRD060）。すべて警告レベルです: 対応していない形式（対応形式は
PNG、JPG、GIF、WEBP、MP4、WEBM）、推奨の横幅 1170px 未満または
4096px 超過、個別画像 5MB 以上、12 秒を超えるアニメーション、
スクリーンショットと説明欄 GIF の合計 15MB 以上、解析できないファイル。
説明欄アセットがない場合、この検査はスキップされます。

同じフォルダーの任意アセットは、存在する場合のみ検査するため、なくても
エラーにはなりません: Page Background 1438×810、Bundle Header
707×232、App Icon 184×184 JPG、Event Cover 800×450、Event Header
1920×622。存在するのにサイズが違う場合はエラー（SRD026）、JPG でない
App Icon は警告（SRD032）です。

`--assets-profile release`（設定キー `assets_profile`）では、Valve
のグラフィックアセット概要で Required とされる Shortcut
Icon（256×256 または 512×512 ICO/PNG）・App Icon・Event Cover も
必須となり、欠落は常時必須のカプセル・ライブラリ画像・スクリーン
ショット5枚以上に加えてエラー（SRD025）になります。既定プロファ
イルは上記の「存在する場合のみ検査」を維持し、Page Background・
Bundle Header・Event Header・Mac アイコンは両プロファイルで任意
です。破損した、または形式の違う Shortcut Icon は存在するものと
みなしません。`--assets` なしの `release` は使用エラーです。

同じフォルダーの実績アイコンも、存在する場合のみ検査します
（`achievements/` サブフォルダー、または `_ACHIEVED` / `_UNACHIEVED` で
終わるファイル名）。アイコンがなければ何も報告しません。ペアの不一致は
SRD072、個数は SRD073（要約情報、100 個超で警告、5,000 個超でエラー）、
バイト単位で同一のアイコン再利用は SRD074、形式・非正方形・64px 未満は
SRD075 警告（サイズ案内は情報）で、破損アイコンは SRD032 を再利用します。

### AI 開示（`--ai-disclosure`）

Steam のコンテンツアンケート（Content Survey）では、ゲームに
Pre-Generated AI コンテンツ（開発中に AI ツールで作られ、ゲームと一緒に
配布されるコンテンツ）や Live-Generated AI コンテンツ（ゲーム実行中に
AI が生成するコンテンツ）が含まれるかを尋ねられます。本ツールは、それを
説明する開示ドラフトファイルが準備できているかだけを検査し、アンケートを
代わりに提出することはありません。

### ストア文案（`--store-copy`）

`--store-copy FILE` はストア文案ドラフトを検査します（SRD064-SRD071）。
ラベル付きセクション（`Name`、`Short description`、`About`、`Tags`、
`Support`）を使ってください。韓国語ラベルと Markdown 見出しも使え、
ラベルのない本文は `About` として扱います。ファイルがない、読めない、
空の場合はエラー（SRD064）で、その他は警告です: TODO/TBD
プレースホルダー（SRD065）、価格・割引表現（SRD066）、日付・リリース
表現（SRD067）、説明欄のリンク・連絡先と連絡先のないサポート欄
（SRD068）、タグの欠如・不足・過多・重複（SRD069）、短い説明の
欠如・長すぎ・マークアップ・`About` の欠如（SRD070）、ゲーム名の欠如・
英語文案の欠如（SRD071）。ヒューリスティックのため、ゲーム内価格や
物語上の日付は誤検出の可能性があります。確認済みの場合はベースラインで
抑制してください。

開示セクション（`EULA`、`Third-party account`、`DRM`、`Anti-cheat`、
`Legal lines`。韓国語ラベルも使えます）も検査します（SRD082-SRD085）:
未決定の開示（すべてなければ情報、一部だけなければ警告）、リンクのみ・
短すぎる・法的表記に言及された EULA、提供者名のないサードパーティ
アカウント、サービス名のない DRM・アンチチート。ビルドにアンチチート・
DRM ファイルや `EULA*.txt` があるのにドラフトが `none` と言う場合、その
矛盾を警告します。

プラットフォーム・アーキテクチャ・言語の宣言（`Platforms`、
`Languages`、`System requirements` セクション。韓国語ラベルも使えます）は
ビルド内の実行ファイルと照合します（SRD089-SRD091）: 宣言した
プラットフォームに対応する実行ファイルがなければ警告（宣言していない
プラットフォームの実行ファイルは情報）、64 ビット・Apple Silicon・
Intel Mac・ARM64 の主張を満たす実行ファイルがなければ警告、未知・
重複・英語欠如の言語名は警告で、ファイル名の証拠がない宣言言語は
情報です。

### Steam Cloud (`--cloud-config`)

`--cloud-config FILE` は JSON 形式の Steam Cloud 設定ドラフトを検査します
（SRD076-SRD081、設定キー `cloud_config`）。ファイルの欠如・読み取り
不可・形式エラー（SRD076）、容量と最大ファイル数（SRD077）、ルートパスと
サブフォルダー（SRD078）、ファイルパターン（SRD079）、OS 制限とルート
オーバーライド（SRD080）、想定セーブファイル（SRD081）を見ます。
Steamworks 設定を読んだりファイルを同期したりはしません。

### SteamPipe ビルドスクリプト（`check-scripts`、`--scripts`）

`check-scripts <path>` は、SteamCMD を実行する前に SteamPipe VDF ビルド
スクリプトを静的に検査します。`<path>` はスクリプトファイル 1 つ、または
`app_build*.vdf` スクリプトを含むフォルダーです。`check --scripts <path>`
は、同じスクリプト検査をビルドフォルダーの検査と一緒に実行します。出力
形式（`--format`）、`--fail-on`、終了コードの契約は `check` と同じです。

- VDF の構文エラーと重複キー（繰り返される `FileMapping` や
  `FileExclusion` など）は、黙って捨てられず保持されて検査されます。
- アプリスクリプトと各デポスクリプトの間の `AppID`、`Depots`、`DepotID`
  の整合性。
- `ContentRoot` が存在しなければなりません。相対パスはスクリプト
  フォルダーを基準に解決し、デポ単位の `ContentRoot` 上書きもアプリ
  スクリプトフォルダーを基準に解決します。
- `SetLive` が `default` の場合はエラーです（デフォルトブランチは
  スクリプトからライブにできません）。`Preview` と `Local` ビルドは
  警告を出します。
- `FileMapping` のマッチング、`Recursive`、`FileExclusion` パターン:
  何にもマッチしないマッピングと、どのデポにもマッピングされていない
  `ContentRoot` 配下のファイルを報告します。
- 各デポの最終ファイル集合について、出荷してはならない残留物を検査
  します: `steam_appid.txt`、`*.pdb` デバッグシンボル、秘密ファイル、
  Unity の `*_DoNotShip` フォルダー。マッピングされた開発残留物（`.log`、
  `.DS_Store` など）やその他のデバッグシンボル（`.ilk`、`.dSYM`、`.debug`）
  は警告を出します。最終デポ集合に実行ファイルが 1 つもない場合も警告
  します（コンテンツ専用デポなら正常な場合があります）。
- `--scan-content`（オプトイン、デフォルトはオフ）を付けると、最終
  マッピングファイルの内容も秘密パターンで検査します。ビルドフォルダー
  検査と同じルールで、一致した秘密の値は出力せず、大きなファイルは一部
  だけを検査してその事実を情報として報告します。
  `check-scripts --scan-content` と
  `check --scripts <path> --scan-content` の両方で使えます。
- `InstallScript` ファイルは存在し、マッピングに含まれ、`Run Process`
  セクションを含まなければなりません。`FileProperties` 項目と未知のキー
  （タイプミスの疑い）、`app_build_<AppID>` / `depot_build_<DepotID>` の
  慣例に反するスクリプトファイル名も報告します。

サンプルスクリプトは `example/steam-scripts/` にあります。そこにある
`1234560` と `1234561` は実際の App / Depot ID ではなくプレースホルダー
なので、自分のものに置き換えてください。

## CI の例（GitHub Actions）

```yaml
- name: Check Steam build folder
  run: |
    python3 steam_release_doctor.py check build/windows \
      --assets marketing/steam \
      --ai-disclosure docs/ai-disclosure.md \
      --require-ai-disclosure \
      --format github
```

`--format github` を使うと検出結果が GitHub Actions の注釈として出力
され、検出が `--fail-on` の重大度に達すると終了コードでジョブを失敗
させます。

リポジトリには、同じチェックを実行する複合（composite）GitHub Action も
含まれています。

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

Action の入力:

- `build-dir`（必須）: チェックするビルドフォルダのパス。
- `assets`: Steam ストア／ライブラリのアートワークフォルダのパス（任意）。
- `ai-disclosure`: AI 開示宣言ファイルのパス（任意）。
- `fail-on`: チェックを失敗させる重大度（`error`、`warning`、`never` の
  いずれか。既定値は `error`）。
- `extra-args`: チェックコマンドに追加する引数。空白で分割され、グロブ
  パターンは展開されません。自分で管理する値だけを渡してください。空白を
  含む引数はここではサポートしません。

## pre-commit

このリポジトリは、ビルドフォルダーに対して
`steam-release-doctor check` を実行する
[pre-commit](https://pre-commit.com/) フックも提供します。
`.pre-commit-config.yaml` に追加してください。

```yaml
repos:
  - repo: https://github.com/sik8h/steam-release-doctor
    rev: <commit-or-tag> # pin to a revision that contains the hook
    hooks:
      - id: steam-release-doctor
        args: [build/windows]
```

フックはステージされたファイル名を受け取らず
（`pass_filenames: false`）、コミットのたびに実行される
（`always_run: true`）ため、ビルドフォルダーは `args` で指定する
必要があります。他の `check` オプションも追加できます。例えば
`args: [build/windows, --assets, marketing/steam,
--require-ai-disclosure]` のように指定します。検出が `--fail-on` の
重大度に達すると、フックはコミットを失敗させます（終了コード 1）。
上の終了コードを参照してください。

## ベースライン、SARIF、HTML 出力

まだ直せない既知の検出がビルドにある場合は、一度ベースラインとして
記録しておきます。

```bash
python3 steam_release_doctor.py check build/windows \
  --write-baseline baseline.json
```

その後 CI でベースラインを渡すと、新しい問題だけがジョブを失敗
させます。

```bash
python3 steam_release_doctor.py check build/windows \
  --baseline baseline.json --format github
```

- `--baseline FILE` は、検査コードとパスがベースラインの項目と一致する
  検出を抑制します。抑制された件数は常に表示され、黙って抑制される
  ことはありません。どの検出とも一致しなくなったベースライン項目は
  情報として報告されるので、整理できます。
- 不正なベースラインファイルはエラーで、終了コード 2 で終わります。
- `--format sarif` は SARIF 2.1.0 を出力します。GitHub code scanning に
  アップロードすると（例: `github/codeql-action/upload-sarif`）、検出が
  リポジトリの Security タブに表示されます。
- `--format html` は、外部リソースのない単一の HTML レポートを出力
  します。概要と検出結果の表を含み、ベースラインで抑制された検出は
  折りたたまれたセクションに表示されます。長いパスは表の中で折り返され、
  スクリーンリーダー向けに列スコープと表キャプションも含まれます。
  `--assets` を併用すると、カプセルプレビューのコンタクトシートも
  含まれます。アセットスロットごとに実際の画像を埋め込んだカードで
  ファイル名、実際のサイズと要求サイズ、形式、容量、状態を表示し、
  不足スロットは空のプレースホルダーで示します。スモールカプセルは
  Steam が自動生成する 184×69・120×45 でも表示し、ロゴは透過
  チェッカーボードの上に置きます。埋め込むのは PNG/JPG のみで、
  1 ファイル 5 MiB・合計 20 MiB までです（スクリーンショット最大
  10 枚）。省略したアセットには理由を表示します。各スロットの代表
  画像を使った、近似的なストア／ライブラリのモックアップ 7 種も
  表示します：ストアページ上部、検索／リスト行、ホームカルーセル、
  セールカード、ライブラリグリッド、最近プレイ、ライブラリ詳細
  （Hero に Logo を重ね、安全領域も表示）。Steam の正確な配置とは
  異なる場合がある近似表示です。スクリーンショットのサムネイルで代表
  画像を切り替え（最大 5 枚）、ライブラリ詳細ではロゴ位置 5 種と安全
  領域の表示切替を選べ、Page Background があればストアページ上部の
  背景に適用されます。レポートには元のアートワークが
  含まれるため、共有時は注意してください。
- `--output FILE` は、どの出力形式でもレポートを `FILE` に書き出します。
  ファイルに書き込めない場合は終了コード 2 で終わります。

たとえば、HTML レポートを CI アーティファクトとして保存できます。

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

## 安定性契約（1.x）

1.0.0 は 1.x 系の安定したインターフェースを宣言します。

- コマンド名、オプション、終了コード（0 合格、1 findings、2 使用法/入出力
  エラー）、検査コード（`SRDxxx`）、JSON スキーマのキーは、1.x の中で
  破壊的な変更を受けません。
- 新しい検査や新しいオプションはマイナーリリースで追加されることが
  あります。
- 既存の検査の重大度が変わる場合は、CHANGELOG に明記します。
- 検査コードの範囲: ビルドフォルダー SRD001-SRD091、SteamPipe
  スクリプト SRD100-SRD147（ベースラインコード SRD140 を含む）、
  検査コードは合計 139 種類。`[$WIN32]` のようなプラットフォーム
  条件はローカルでは評価できないため、条件付き項目は SRD147 info
  として報告し、無条件に適用されるものとしては扱いません。
- JSON 出力キー: トップレベルは `tool`、`version`、`build_dir`、
  `summary`、`findings`、`suppressed_findings`。`summary` は `files`、
  `total_bytes`、`errors`、`warnings`、`infos`、`suppressed`、各 finding
  は `code`、`severity`、`path`、`message`、`hint` を持ちます。
  `check-scripts` では `build_dir` の値はスクリプトフォルダーのパスです。

## 制限事項

- 静的検査のみで、ゲームを実行することはありません。
- DLL 検査は PE インポートテーブルを読むため、実行時に動的に読み込まれる
  ライブラリは見えません。
- 4 MiB を超えるファイルの秘密パターン検査は先頭と末尾の各 512 KiB のみを
  見るため、大きなファイルの中ほどに隠れた秘密を見逃す場合があります。
- スクリプト検査はローカルのみです。デポが App Admin に登録されているか、
  パッケージに含まれているか、`SetLive` ブランチが存在するかはローカル
  では確認できません。
- 実際の Windows マシンではまだ確認できていません。
- Valve は画像サイズやアンケートの文言をいつでも変更できます。提出前に
  公式ドキュメントを再確認してください。

## 公式ドキュメント

- グラフィックアセット概要: https://partner.steamgames.com/doc/store/assets
- コンテンツアンケート（AI 開示を含む）: https://partner.steamgames.com/doc/gettingstarted/contentsurvey
- Steamworks API 概要（`steam_appid.txt` を含む）: https://partner.steamgames.com/doc/sdk/api
- Steam へのアップロード（SteamPipe スクリプト）: https://partner.steamgames.com/doc/sdk/uploading
- インストールスクリプト: https://partner.steamgames.com/doc/sdk/installscripts

## ライセンス

MIT。[LICENSE](LICENSE) を参照してください。
