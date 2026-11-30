# promilia2UIGF

通过读取游戏内存的方式，将 macOS PlayCover 的《蓝色星原：旅谣》抽卡记录导出为[Astrionyx](https://astrionyx.vinking.top/)可用的 UIGF v4.2 JSON 文件

> [!WARNING]
> 脚本以只读方式访问游戏的内存以获取抽卡记录，无法保证 100% 安全。使用时不排除会触发游戏风控，导致账号被封禁。使用前请知晓相关风险。
>
> This script uses read-only access to the game's memory to retrieve your pull history. Even read-only access may trigger the game's security checks and lead to an account ban. Please consider this risk before running the script.

## how to use

1. 启动游戏
2. 终端运行

   ```sh
   sudo python3 promilia2uigf.py
   ```
   输入登录密码授权脚本访问游戏内存

3. 终端提示 `请进入抽卡数据界面，依次查看每个卡池的抽卡数据，并翻到卡池末页` 后，进入游戏的抽卡记录界面。依次打开全部卡池，从第一页翻到末页。

卡池记录核对完整后，脚本会在同目录生成 `azur_promilia_gacha_records_all_uigf.json`。

UID 默认留空，可通过 `--uid 123456789`替换为自己的 UID。脚本抓取默认超时时间 900 秒，可用 `--timeout 1800` 调整超时时间。

## license

采用 [MIT](LICENSE)。
