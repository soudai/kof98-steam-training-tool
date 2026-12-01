Steam版『THE KING OF FIGHTERS '98 ULTIMATE MATCH FINAL EDITION』のネオジオモード用トレーニングツールです。

## 使い方

1. 下の zip をダウンロードして、好きな場所に展開する。
2. ゲームを起動し、ネオジオモードの2人対戦でラウンドを始める。
3. `Kof98Trainer.exe` を実行し、ゲームのウィンドウを前面にする。
4. F9 でメニューが開く。終了は F12。

操作の詳細は同梱の `Manual.md` を見てください。

## 注意

- **オフライン専用です。** ゲームのメモリと実行中のコードを書き換えるので、オンライン対戦では使わないでください。
- 対応しているのは 64bit 版（`KingOfFighters98UM_x64.exe`）のビルド 8170224 です。ゲームが更新されると動かなくなります。
- 実行ファイルに署名はありません。初回の起動時に「WindowsによってPCが保護されました」という青い画面（SmartScreen の警告）が出ます。対処は下の「警告が出たとき」を見てください。
- ツールは必ず F12 で終了してください。強制終了すると、ゲームのパッド入力が効かなくなることがあります。
- 非公式のツールで、SNK および Code Mystics とは無関係です。利用は自己責任でお願いします。

## 警告が出たとき

「WindowsによってPCが保護されました」という青い画面は、署名のない実行ファイルをブラウザでダウンロードしたときに出る警告です。ウイルスとして検知されたわけではありません。次のどれかで実行できます。

- **その場で実行する**：画面の「詳細情報」を押し、右下に出る「実行」を押す。
- **展開する前にブロックを解除する**：zip を右クリック →「プロパティ」→「許可する」にチェック →「OK」。そのあとで展開する。
- **PowerShell でダウンロードする**：ブラウザを使わずに入手すると、警告の対象になりません。次の2つを順に実行します。

```powershell
Invoke-WebRequest "https://github.com/soudai/kof98-steam-training-tool/releases/download/{{TAG}}/kof98-steam-training-tool-{{TAG}}-win-x64.zip" -OutFile "$env:USERPROFILE\Downloads\kof98-trainer.zip"
```

```powershell
Expand-Archive "$env:USERPROFILE\Downloads\kof98-trainer.zip" -DestinationPath "$env:USERPROFILE\Downloads\kof98-trainer" -Force
```

PowerShell での入手は SmartScreen の確認を通らないだけで、安全性を保証するものではありません。配布元を信頼できる場合にだけ使ってください。

「詳細情報」を押しても「実行」が出ない場合は、PC の設定で署名のないアプリの実行が禁止されています。その設定のままでは実行できません。

## 動作環境

Windows 10 / 11（.NET Framework 4.x。Windows に標準で入っています）
