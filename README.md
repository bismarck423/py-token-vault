# Modern Token Vault

Modern Token Vault 是一个基于 Python 编写的本地凭据加解密安全保险箱。应用采用零知识（Zero-Knowledge）本地存储架构，专为网络安全从业人员及开发者设计，用于本地安全托管各类敏感 API Key、Session Token 及临时凭据，防止因主机中木马、钓鱼或代码误推至公开公网导致的凭据泄露。

## 技术特性与安全设计

1. 认证加密（Authenticated Encryption）
   系统弃用了传统的 CBC 等容易受到密文填塞攻击（Padding Oracle Attack）的加密模式，全面采用业界推荐的 AES-256-GCM 认证加密方案。在提供高强度加密的同时，自带底层明文完整性校验，天然防御密文篡改。

2. 密钥拉伸与动态盐（Key Stretching & Dynamic Salt）
   主密码不作为密钥直接参与加密。应用使用 PBKDF2-HMAC-SHA256 算法，配合 100,000 次哈希迭代进行密钥派生。并且每次用户执行保存或更新操作时，系统都会重新生成 16 字节的随机盐（Salt）并重算密钥，最大化对抗离线彩虹表与暴力破解。

3. 原子化安全写入（Atomic Write）
   为防止程序在写入数据时因断电、崩溃或磁盘满导致原始数据文件损坏为 0 字节，应用引入了原子替换逻辑。数据会优先写入临时缓存文件，校验成功后调用系统级 os.replace 覆盖原库，确保数据的绝对健壮性。

4. 剪贴板生命周期保护（Clipboard Security）
   在解密并复制 Token 后，应用会启用异步定时器，在 15 秒后强制清空系统剪贴板并覆盖残留痕迹，防御后台恶意的剪贴板监听程序（Clipboard Hijacker）。

## 目录结构

token_manager/
├── assets/                  # 静态资源及图标目录
│   ├── shield.png
│   └── vault.ico
├── .gitignore               # 全局本地数据/缓存安全屏蔽配置
├── LICENSE                  # 开源协议说明
├── README.md                # 项目说明文档
├── modern_token_vault.py    # 安全加解密核心及 UI 源码
└── requirements.txt         # 生产环境依赖声明

## 环境要求与运行

1. 安装依赖环境：
   确保本地已配置 Python 3.8+ 环境，在项目根目录下执行以下命令安装密码学核心库及现代 GUI 库：
   pip install -r requirements.txt

2. 启动应用：
   直接运行源码启动客户端：
   python modern_token_vault.py

## 自行编译与打包（生成 .exe）

本项目不直接在仓库中提供编译后的二进制程序，以确保供应链的透明性与安全性。如需在 Windows 环境下脱离 Python 环境运行，请按照以下步骤自行打包：

1. 安装打包工具：
   pip install pyinstaller

2. 执行编译命令（包含图标集成）：
   pyinstaller --noconsole --onefile --icon=assets/vault.ico modern_token_vault.py

3. 获取成品：
   编译完成后，生成的独立可执行文件 modern_token_vault.exe 将存放在根目录下的 dist/ 文件夹内。你可以直接将其移出使用。

## 免责声明

本工具仅作为本地安全实验及个人凭据辅助管理使用。用户需自行妥善保管初始化时设置的主密码，一旦主密码丢失，由于本工具采用零知识加密机制，任何人都无法强制恢复加密的数据库文件。