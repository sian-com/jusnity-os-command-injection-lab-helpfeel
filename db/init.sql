-- 学習・検証用の脆弱構成DB初期化スクリプト
-- すべて架空のサンプルデータ（実在の人物・アカウント・画像とは無関係）

-- 画像変換サーバーが使うアプリ用ロール（教材用の固定パスワード）
CREATE ROLE lab_app WITH LOGIN PASSWORD 'lab_only_app_pw';

-- ユーザーに関する情報（公式発表の「ユーザーに関する情報」に対応する架空テーブル）
CREATE TABLE users (
    id SERIAL PRIMARY KEY,
    display_name VARCHAR(64) NOT NULL,
    email VARCHAR(128) NOT NULL,
    password_hash VARCHAR(128) NOT NULL,
    plan VARCHAR(32) NOT NULL
);

-- 画像に関するメタデータ（公式発表の「画像に関するメタデータ」「削除済み画像に関するメタデータ」に対応）
CREATE TABLE image_metadata (
    image_id VARCHAR(32) PRIMARY KEY,
    uploader_ip VARCHAR(40) NOT NULL,
    user_agent VARCHAR(128) NOT NULL,
    title VARCHAR(128) NOT NULL,
    ocr_text TEXT NOT NULL,
    deleted BOOLEAN NOT NULL DEFAULT false,
    deleted_at TIMESTAMPTZ
);

-- 架空のユーザー（名前・メールはすべて見本。ハッシュ値もダミー）
INSERT INTO users (display_name, email, password_hash, plan) VALUES
('山田 太郎', 'taro.yamada@example.com', 'dummyhash$01$0000000000000000', 'free'),
('佐藤 花子', 'hanako.sato@example.com', 'dummyhash$02$0000000000000000', 'standard'),
('鈴木 一郎', 'ichiro.suzuki@example.com', 'dummyhash$03$0000000000000000', 'free'),
('高橋 美咲', 'misaki.takahashi@example.com', 'dummyhash$04$0000000000000000', 'group'),
('田中 健太', 'kenta.tanaka@example.com', 'dummyhash$05$0000000000000000', 'free'),
('伊藤 裕子', 'yuko.ito@example.com', 'dummyhash$06$0000000000000000', 'standard'),
('渡辺 誠', 'makoto.watanabe@example.com', 'dummyhash$07$0000000000000000', 'free'),
('中村 彩', 'aya.nakamura@example.com', 'dummyhash$08$0000000000000000', 'group'),
('小林 翔', 'sho.kobayashi@example.com', 'dummyhash$09$0000000000000000', 'free'),
('加藤 直美', 'naomi.kato@example.com', 'dummyhash$10$0000000000000000', 'standard');

-- 公開中の画像メタデータ（削除されていない）
INSERT INTO image_metadata (image_id, uploader_ip, user_agent, title, ocr_text, deleted, deleted_at) VALUES
('img000000000001', '203.0.113.11', 'lab-agent', 'screenshot-01.png', 'sample ocr text 01', false, NULL),
('img000000000002', '203.0.113.12', 'lab-agent', 'screenshot-02.png', 'sample ocr text 02', false, NULL),
('img000000000003', '203.0.113.13', 'lab-agent', 'diagram-03.gif', 'sample ocr text 03', false, NULL),
('img000000000004', '203.0.113.14', 'lab-agent', 'capture-04.png', 'sample ocr text 04', false, NULL),
('img000000000005', '203.0.113.15', 'lab-agent', 'capture-05.mp4', 'sample ocr text 05', false, NULL);

-- 最近（60日以内）に削除された画像のメタデータ
INSERT INTO image_metadata (image_id, uploader_ip, user_agent, title, ocr_text, deleted, deleted_at) VALUES
('imgdel000000r01', '203.0.113.21', 'lab-agent', 'recent-del-01.png', 'sample ocr text r01', true, now() - interval '10 days'),
('imgdel000000r02', '203.0.113.22', 'lab-agent', 'recent-del-02.png', 'sample ocr text r02', true, now() - interval '30 days');

-- だいぶ前（60日より前）に削除された画像のメタデータ。保持ポリシーが無いため残り続けている状態
INSERT INTO image_metadata (image_id, uploader_ip, user_agent, title, ocr_text, deleted, deleted_at) VALUES
('imgdel000000o01', '203.0.113.31', 'lab-agent', 'old-del-01.png', 'sample ocr text o01', true, now() - interval '400 days'),
('imgdel000000o02', '203.0.113.32', 'lab-agent', 'old-del-02.png', 'sample ocr text o02', true, now() - interval '500 days'),
('imgdel000000o03', '203.0.113.33', 'lab-agent', 'old-del-03.png', 'sample ocr text o03', true, now() - interval '900 days');

-- 過大な権限：アプリ用ロールが users を含む全テーブルを読める（到達可能なDBから大量取得できてしまう状態）
GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO lab_app;
GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO lab_app;
