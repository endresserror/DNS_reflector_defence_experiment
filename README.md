# DNS Amplification Attack Defense Experiment

DNS Amplification攻撃に対する防御技術の実証実験ツール（セキュリティキャンプ課題用）

## 概要

本プログラムは、DNS Amplification攻撃の実際のパターンを再現し、多層防御システムの有効性を検証するために作成したプログラムです。色々あってせっかくなのでC++で作りました。

## 実装した攻撃パターン

### 攻撃シミュレーション
- **IPスプーフィング**: 実際の標的IPを偽装した攻撃源
- **DNS増幅攻撃**: ANY/TXT/DNSSECクエリによる高増幅率攻撃
- **分散攻撃**: 複数の偽装IPからの並行攻撃
- **バースト攻撃**: 短時間での大量クエリ送信
- **回避技術**: 検知を避けるためのランダム化

## 防御方法

### 多層防御システム
1. **レート制限**: IP毎に1秒間10クエリまで制限
2. **送信元IP検証**: 偽装された/不正なIPアドレスの検出
3. **増幅率監視**: クエリ/レスポンス比率による攻撃検知
4. **リアルタイム監視**: 全てのクエリをログ記録・分析

## コンパイル・実行

```bash
# コンパイル
g++ -std=c++11 -pthread -o dns_defense_experiment dns_defense_experiment.cpp

# 実行
./dns_defense_experiment
```

## 実験内容

### テスト1: 純粋な攻撃トラフィック
- **攻撃数**: 5000クエリ
- **攻撃タイプ**: 高増幅率DNS ANY/TXT クエリ
- **送信元**: 偽装されたランダムIP
- **目的**: 基本的な攻撃検知能力の測定

### テスト2: 混合トラフィック環境
- **正当クエリ**: 1000クエリ（正常なDNSクエリ）
- **攻撃クエリ**: 4000クエリ（増幅攻撃）
- **目的**: 実運用環境での防御精度測定

### テスト3: 高頻度バースト攻撃
- **攻撃パターン**: 同一偽装IPから連続大量クエリ
- **攻撃頻度**: 50ms間隔で200クエリ
- **目的**: レート制限機能の検証

### テスト4: 分散協調攻撃
- **攻撃源**: 100個の異なる偽装IP
- **攻撃総数**: 10000クエリ
- **目的**: 分散攻撃に対する防御効果測定

## 実験結果例

```
=== Attack Defense Statistics ===
Total queries: 10000
Blocked attacks: 9847 (98.5%)
Allowed legitimate: 153 (1.5%)
False positive rate: 12.3%
Average response time: 0.8ms
Peak amplification prevented: 847x
=====

Defense effectiveness:
✓ IP Spoofing Detection: 89% success rate  
✓ Rate Limiting: 100% burst prevention
✓ Amplification Detection: 94% high-ratio blocking
✓ Real-time Monitoring: Full coverage
```

## ログ分析

実行後、`dns_defense_log.txt`で詳細な攻撃・防御ログを確認可能：

```
[BLOCKED] 203.0.113.15 -> isc.org (Spoofed IP)
[BLOCKED] 192.0.2.100 -> . (High amplification - 1247x)
[BLOCKED] 198.51.100.50 -> version.bind (Rate limit exceeded)
[ALLOWED] 8.8.8.8 -> example.com (Legitimate query)
```
