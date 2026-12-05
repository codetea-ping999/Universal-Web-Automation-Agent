# Universal Web Automation Agent

Phase 0 の開発途中です。現在の CLI は、ネットワークや実サイトに接続しない合成 fixture で、操作の提案・ポリシー判定・承認・実行記録・検証を試します。実ブラウザの隔離、外部サイト、ログイン、本番データには対応していません。

## セットアップ

Python 3.12 以上が必要です。以下は macOS/Linux の例です。

```sh
python3 -m venv .venv
. .venv/bin/activate
python -m pip install -e '.[test]'
```

Windows PowerShell では、仮想環境の有効化に `.venv\Scripts\Activate.ps1` を使います。Windows の実機動作は未検証です。依存パッケージのインストールにはネットワーク接続が必要な場合があります。実行時に API キーは不要です。

## fixture を実行する

```sh
# 合成テーブルを読み取り、検証済みの行を JSON で表示
uwa run --scenario read-table

# 合成フォームの操作を表示するだけで、送信しない
uwa run --scenario approved-form --allow-write --dry-run

# 合成フォームの送信前に APPROVE と入力して承認
uwa --db audit.sqlite run --scenario approved-form --allow-write
```

最後のコマンドは合成 fixture のみに送信します。応答の `run_id` を使うと、記録の確認と終了済み run の削除ができます。

```sh
uwa --db audit.sqlite show RUN_ID
uwa --db audit.sqlite delete RUN_ID
```

`--db` を省略するとメモリ上に保存され、プロセス終了後に履歴は残りません。削除は SQLite 上の論理削除で、バックアップやファイルの完全消去は保証しません。7日後の自動削除は未実装です。終了していない run は削除できません。SQLite は単一 runner で使ってください。

異常終了した run は、同じ DB を使う runner が**すべて停止していることを確認してから** `uwa --db audit.sqlite recover RUN_ID` で停止状態へ移せます。実行中の操作は再送せず、結果が不明な場合は `NEEDS_RECONCILIATION` とします。このコマンドは他の runner の稼働を自動検出しません。

## テスト

```sh
python -m pytest -q
python -m compileall -q src
```

現在の設計と制限は [実装状況](docs/core-implementation.md)、Phase 0 の完了条件は [セキュリティ・検証計画](docs/phase-0-security-and-validation.md) を参照してください。合成 fixture の成功は実サイトでの安全性を意味しません。
