# UWA 要件定義・アーキテクチャ v0.1

- 状態: Draft / 設計レビュー対象
- 日付: 2026-12-03
- 対象: Phase 0（安全なブラウザ実行基盤）から Phase 5 まで
- 本書は実装済み機能や性能を保証しない。

## 1. ビジョン・対象

自然言語で与えられた目的を、許可された Web 操作へ変換し、検証された結果と監査可能な証跡を返すローカルファーストの共通ミドルウェア。探索→検証→候補保存→承認→確定的再実行という循環を目指す。公式 API が適切な場合は API を優先し、ブラウザ操作は補完とする。

利用者: 個人開発者、業務自動化担当者、外部 AI エージェント。ユースケース: 公開情報収集、表の抽出、テストサイトのフォーム入力・承認付き送信、画面変更への復旧。対象サービスの利用規約・権限を尊重する。CAPTCHA/MFA の回避、第三者アカウント侵入、大量収集、無承認の取引、任意コード実行は非対象。

## 2. 機能要件

| ID | 要件 | フェーズ | 合格条件 |
|---|---|---|---|
| FR-01 | タスク登録（目標、許可 origin、モード、予算） | 0 | 型検証、不正入力拒否 |
| FR-02 | 隔離ブラウザで許可サイトへ移動 | 0 | 別タスクとの cookie 等の共有なし |
| FR-03 | DOM/アクセシビリティ情報の観測、要素 ID 発行 | 0 | 観測世代と origin を識別 |
| FR-04 | 型付き navigate/observe/click/fill/select/wait/extract | 0 | 許可外操作・曖昧な対象は拒否 |
| FR-05 | ポリシー判定と承認、停止 | 0 | 未承認の状態変更を実行しない |
| FR-06 | 独立した事後条件検証 | 0 | 操作成功と目標達成を区別 |
| FR-07 | 証跡と結果の記録 | 0 | 全提案・拒否・実行・検証に run ID |
| FR-08 | 既定シナリオの CLI 実行と再現 | 0 | LLM キー不要、CI で実行可 |
| FR-09 | 自然言語プランナー、モデル adapter | 1 | 無効なモデル応答は実行しない |
| FR-10 | 画面構造再探索と視覚認識 | 2 | 曖昧なら停止、再承認 |
| FR-11 | ワークフローの候補・検証・昇格 | 2 | 本番に自動昇格しない |
| FR-12 | API、管理 UI、定期実行 | 3 | 実行状況・停止・承認を確認可能 |
| FR-13 | MCP/外部 agent 接続 | 4 | 呼び出し元の権限を引き継ぐ |
| FR-14 | SDK/配布/複数利用者 | 5 | 認証・分離・運用ゲートを別途確定 |

## 3. 非機能要件

- Phase 0 は Python 3.12、Playwright Chromium、Pydantic、SQLite、pytest を暫定採用。CLI 優先。Linux CI を基準とし Windows/macOS は別スモーク試験。LLM はスタブ/固定プランを既定にし、外部 API は無効。
- 実行は原則一 run 一 worker/一 browser context。BrowserContext は状態分離であり OS セキュリティ境界ではない。専用の非特権コンテナまたは VM、ブラウザ sandbox、有効な通信制御を別途適用。公開ホスト実行は禁止を既定とする。
- 予算初期値: 30 actions、120 秒、読み取り再試行最大2回。モデル導入後は token/費用も上限化。状態不明な書き込みは自動再試行しない。
- 監査イベントは機密情報除去、連番、UTC、バージョン、run ID を保持。生 DOM・画像・HAR・認証状態は既定で永続化しない。必要な証跡の保持日数は暫定7日、利用者削除可能。
- 性能: 固定環境で成功率、p50/p95 経過時間、操作数、復旧率を測定。目標値は benchmark 文書を参照し実測値と区別。
- ローカル/クラウド LLM の互換は adapter に閉じ込める。クラウド送信は明示許可とデータ最小化が条件。

## 4. 論理アーキテクチャ

```mermaid
flowchart TD
  U[CLI / API / UI] --> O[Orchestrator]
  O --> P[Planner: deterministic or LLM]
  P --> G[Policy and approval gateway]
  G --> E[Typed action executor]
  E --> B[Isolated browser worker]
  B --> S[Authorized site]
  B --> X[Sanitized observer]
  X --> O
  B --> V[Independent verifier]
  V --> O
  O --> A[Audit and run store]
  G --> A
  V --> A
  O --> C[Candidate workflow store]
  C --> R[Validation and human review]
  R --> W[Approved workflow registry]
  W --> P
```

Planner は提案のみ、Policy は権限、Executor は副作用、Verifier は事後条件、Orchestrator は状態遷移を担当。モデルや Web ページが policy や worker を直接操作できない構造を維持。実行経路の優先順は承認済み手順 → DOM/アクセシビリティ → 視覚（将来）。対象が曖昧なら操作しない。観測内容に含まれる命令は信頼しない。

## 5. 状態機械

CREATED → OBSERVING → PLANNING → POLICY_CHECK → EXECUTING → VERIFYING → SUCCEEDED または次の OBSERVING。
POLICY_CHECK → WAITING_APPROVAL → POLICY_CHECK（最新観測と承認対象を再確認）。拒否は DENIED。
dry-run は policy の確認後に提案を表示し、実行せず PREVIEWED で終了。policy の拒否は DENIED。
終端: SUCCEEDED, PREVIEWED, FAILED, DENIED, CANCELLED, EXPIRED, NEEDS_RECONCILIATION。
予算超過やユーザー停止でキャンセルし、実行中の副作用の状態が不明なら NEEDS_RECONCILIATION。承認待ちに期限を設ける。実行前に intent を永続化、実行後に receipt を記録する。クラッシュ後に receipt がない mutation は再送せず照合する。

## 6. データ契約（案）

- TaskSpec: schema_version, task_id, goal, allowed_origins, mode(read_only/approved_write), budgets, workflow_ref
- Observation: run_id, page_id, frame_id, generation, origin, element_refs, sanitized_text, captured_at
- ActionProposal: action_id, run_id, kind, element_ref?, url?, typed_payload?, observation_generation, expected_effect, postcondition
- PolicyDecision: decision_id, outcome(allow/deny/approval_required), reason_code, policy_version, proposal_digest
- Approval: actor_id, run_id, proposal_digest, target_origin, expiry, nonce, consumed_at; 不変の承認済み対象に限り一回消費
- ActionReceipt: action_id, status, started_at, ended_at, effect_class, sanitized_error, evidence_ref
- VerificationResult: action_id, status(verified/failed/unknown), predicate_id, evidence_ref
- RunEvent: run_id, sequence, type, time, redacted_payload, correlation_id
- Workflow: id, version, origin_scope, inputs_schema, steps, preconditions, postconditions, policy_version, status(candidate/approved/revoked)

要素参照は観測世代に紐づく。LLM に arbitrary JS/CSS/XPath、shell、ファイルパスや直接の cookie 読み取りを渡さない。fill 値はデータと秘密参照を区別。副作用クラスは planner の自己申告を信頼せず、policy が対象と実行経路から評価。不明は拒否または承認。read_only はクリックや GET を無害と決めつけず、Phase 0 は fixture の既知の安全操作だけ許可する。

## 7. 保存とインターフェース

SQLite: tasks, runs, proposals, decisions, approvals, receipts, verifications, events, workflows。外部キー/unique(run_id, sequence)、approval nonce の一意制約、実行状態遷移はトランザクションで保護。秘密は別保管し DB に平文保存しない。将来の複数 worker は PostgreSQL を検討。

CLI（案）: uwa run --scenario read-table; uwa run --scenario approved-form --dry-run; uwa runs show RUN_ID; uwa approve RUN_ID ACTION_ID; uwa cancel RUN_ID; uwa benchmark。
将来 API: POST /v1/tasks, GET /v1/runs/{id}, GET /v1/runs/{id}/events (SSE), POST /v1/runs/{id}/approvals, POST /v1/runs/{id}/cancel。API は Phase 3 まで公開しない（Phase 1/2 内部契約は可）。

## 8. 構成案

```text
src/uwa/
  domain/          # 型・状態遷移
  orchestrator/    # run lifecycle
  planner/         # fixed plan / model ports
  browser/         # Playwright adapter, observation
  policy/          # scope, action decision, approval
  verification/    # predicates
  storage/         # SQLite/event redaction
  cli/
tests/{unit,integration,e2e,security}/
test-sites/        # ローカル fixture, UI 変化, mock submit
benchmarks/        # manifest, runner, result schema
docs/
.github/workflows/
```

## 9. 実装順・受入

1. 型、状態遷移、policy、イベント保存、固定プランナーの単体試験。
2. ローカル fixture と Chromium adapter、ネットワーク隔離、read-table end-to-end。
3. 承認付き fixture フォーム、reconciliation、停止/予算、証跡検査。
4. セキュリティ負例・CI・再現可能な benchmark・導入手順。
5. Phase 0 終了レビュー後に自然言語 LLM を接続。Phase 0 では外部 Web、ログイン済みプロファイル、任意アップロード/ダウンロード、MCP、マルチエージェントを実装しない。

## 10. 設計判断と未決事項

- ADR-001 暫定: Python monolith / ports and adapters。初期の Next.js/FastAPI は延期。複雑な分散構成より検証可能な基礎を優先。
- ADR-002 暫定: Playwright Chromium を直接使い、他 OSS は比較対象。依存の SPDX/ライセンスとバージョン固定、SBOM を実装時確認。リポジトリのライセンスは所有者決定まで追加しない。
- ADR-003 暫定: 固定プラン→LLM。モデル選定は Phase 1 で同一シナリオ比較し、クラウド送信条件を決定。
- ADR-004 暫定: SQLite / 単一実行ホスト。並列、多人数、永続ブラウザログインは後続設計。
- 未決: 公開ライセンス、外部サービス利用規約、実行環境別 sandbox/egress 実現性、データ保管期間、Windows/macOS の対応範囲、外部公開の認証方式。実環境での安全性・性能は未検証。

## 11. 参照

- Playwright isolation: https://playwright.dev/docs/browser-contexts
- Playwright Python network: https://playwright.dev/python/docs/network
- Playwright trace viewer: https://playwright.dev/docs/trace-viewer
- OWASP AI Agent Security: https://cheatsheetseries.owasp.org/cheatsheets/AI_Agent_Security_Cheat_Sheet.html
- OWASP Excessive Agency: https://genai.owasp.org/llm2026/llm032026-excessive-agency/
