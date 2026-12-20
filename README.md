# SafariStaticBlockFix (Dopamine Rootless / iOS 16.3)

修复 iOS 16.3.x（Safari 16.3）因不支持 ES2022 Class Static Initialization Block (`static{...}`) 导致 `tensorhub.art` 等现代 Nuxt/Vite 网页无法启动、按钮点不动的问题。

## 工作原理
仅注入 `com.apple.WebKit.WebContent` 渲染进程，在 `WebCore::TextResourceDecoder::decodeAndFlush` 阶段将打包工具生成的无副作用类名标记 `static{<ident>(this,"<name>")}` 替换为等长空格，零副作用、不破坏 Cookie / 登录 / 图片加载。

## 免费云端编译 `.deb`（无需 Mac）
1. 在 GitHub 上新建一个仓库（公开或私有均可）。
2. 将本文件夹内的所有文件（包括隐藏文件夹 `.github/workflows/build.yml`）上传到该仓库。
3. 打开仓库顶部的 **Actions** 标签页，等待 `Build Rootless Deb` 运行完成（约 1~2 分钟）。
4. 点进本次运行记录，在底部 **Artifacts** 处下载 `SafariStaticBlockFix-rootless-deb`，解压即得 `.deb` 安装包。
5. 将 `.deb` 传到 iPhone，用 **Sileo** 或 **Filza** 安装，然后重启 Safari（上划杀掉 Safari 后台再重新打开）即可生效。
