# 数据、日志和恢复操作手册

适用于 Reign v0.5.3-pre.1。登录管理设备的 `reign-portal` 并使用管理员账号。日常操作在本机浏览器完成，远程连接沿用 Route。整卷恢复由持有数据卷的管理员在停服后执行。

## 选择恢复方式

| 需要处理的情况 | 操作 | 影响 |
| --- | --- | --- |
| 单个产品误删或改错配置 | 「数据与配置」选择该服务的恢复点 | 断开该服务的连接并撤销相应应用授权。其他服务与账号库保留 |
| 新组件版本无法启动 | 等待 Reign 自动恢复原程序和原数据 | 新版本在副本上运行，注册、校验或提交失败时不会切换生效 |
| 需要退回旧程序 | 「服务中心」选择上一个兼容版本 | 使用当前数据副本。不同清单、数据格式、数据库结构或文件声明不允许直接回滚 |
| 主机损坏、卷丢失、整机迁移 | 从卷外离线备份恢复到新卷 | 全部旧会话、授权、设备入口失效。保留用户、个人空间、身份根、组件、配置和审计 |

### 单服务备份与恢复

1. 在「数据与配置」选择服务并查看数据库、文件、缓存和其他数据的占用。数据库占用来自 PostgreSQL。S3 分别显示逻辑大小、编码后大小与节省量。日志与备份分别计数。
2. 点击「立即备份」。Reign 会暂时停止该实例，复制独立的持久文件和数据库，保存配置快照，计算 SHA-256 并登记恢复点。已停用的服务保持停用。大型书库的手动备份时间和可用磁盘空间取决于完整数据量。
3. 展开「恢复此备份」，核对来源、时间、程序版本、数据格式和结构版本，输入完整服务 ID。Reign 会先尝试保留当前状态，再把指定恢复点复制到新的数据目录，检查摘要、文件和数据库。当前数据库损坏时可读残留单独标为「仅留存」。无法安全读取的目录会阻止恢复。
4. 同一产品和发布者的旧格式可由当前签名程序向前迁移。需要迁移的停用服务会短时启动校验，完成后仍为停用。失败时原服务指针保持不变。成功后应用需要重新登录。恢复不会重置宿主审计或日志策略。
5. 删除备份需再次输入服务 ID。每个服务最多登记 100 份，正常迁移和恢复也需要留出恢复点名额。达到上限后先做卷外备份，确认后删除不再需要的记录。卸载默认保留数据与备份。

**恢复点要和状态卷一起保留。** 自动恢复点保存 PostgreSQL 压缩归档和 S3 不可变对象引用。手动备份还会下载编码后的文件内容。删除或覆盖业务文件时，只清理本实例明确记录且没有任何引用的对象。请勿手动清空桶前缀。缓存不纳入恢复点，停用服务后可以清理。

### 日志中心和审计记录

- 按服务、级别或结果、关键词、请求 ID、UTC 时间范围筛选。结束分钟包含在内。默认显示最近 50 条，按游标翻页。开启自动刷新后每 3 秒更新一次，展开详情时暂停。
- 在日志详情中选择「关联审计」，或在业务审计中选择「关联日志」。宿主根据实际调用单独记录 Route 结果。SDK、stdout 和 stderr 内容来自组件，不能证明操作者身份。
- 选中具体服务或 Reign 后可以更改最低日志级别、保留天数和容量。保存后无需重启。每个服务单独计算容量，超额时先删旧日志并预留空间。逻辑容量含记录开销。PostgreSQL 索引、历史行版本和预留页另计。
- 「导出记录」按当前筛选条件从当前页开始导出最多 500 条 NDJSON。诊断包使用 JSON，包含版本、服务在线状态、结构版本、丢弃计数和筛选后的日志。下载动作记入审计。发送给其他人之前请再次核对用户标识和业务数据。
- 诊断队列最多 1024 项。磁盘写入失败或队列饱和会增加本次启动的丢弃计数。审计单独写入账号库，不受普通日志保留策略影响。当前版本未提供不可篡改的外部审计仓库，需要定期导出并安排卷外备份。

## 整卷离线备份

备份目录包含账号数据、Route 身份私钥、Wasm 业务数据、服务包、业务数据库、持久文件、服务配置及解密密钥、审计、日志策略和本地恢复点。**整个目录含敏感数据，归档本身没有额外加密。** 请选择受保护的加密存储，限制访问，另行保管完整性摘要。不要将备份上传到公共仓库。诊断日志、缓存、运行目录和待安装文件不在归档中。

另外保留 `reign.toml`、`.env`、`compose.yaml` 和 `plugins/`。保存原始 `issuer`、信任的发布公钥和运行架构。服务包签名私钥由发布者另行保管，部署主机不需要该私钥。

以下命令在 Linux Docker 主机上的部署目录执行。预先准备位于账号卷外、允许容器 UID 10001 写入的专用目录。示例路径可替换为另一个已挂载的备份盘路径。

```sh
backup_root=/srv/backups/reign
sudo install -d -m 0700 -o 10001 -g 10001 "$backup_root"
snapshot="reign-$(date -u +%Y%m%dT%H%M%SZ)"
docker compose stop reign
docker compose run --rm --no-deps --pull never -T \
  -v "$backup_root:/backup" reign backup --output "/backup/$snapshot"
docker compose run --rm --no-deps --pull never -T \
  -v "$backup_root:/backup:ro" reign verify-backup --input "/backup/$snapshot"
docker compose up -d --no-build --pull never --wait
```

`backup` 只写新目录。进程持有卷锁时拒绝离线操作。请确认备份与校验命令均返回零，并保存输出的摘要。中途失败时先查磁盘空间、目录属主、发布公钥和实例状态，再决定何时恢复原服务。散列校验能发现缺失和内容变化，不能证明备份来源，只使用可信备份。

数据库使用 `pg_dump` 自定义归档，采用 Zstandard 级别 3。S3 对象按当前编码独立备份，恢复时在新的存储前缀内重新写入。卷外副本必须涵盖整个备份目录，单独保存 `/data` 或某一个数据库均不完整。恢复首先在临时主库中验证，再为每个业务库重新签发独立身份，使用单个恢复事务写入空目标库。需要足够的临时空间和创建库、角色的权限。

## 配套存储的备份与恢复

数据库和对象文件必须处于同一备份时间点。使用上面的整卷备份命令时只停止 Reign，保留 PostgreSQL 和 RustFS 运行。备份包含使用中的文件内容，**不会携带公共存储连接凭据或管理页的存储选择**。在目标端准备可写的存储桶并验证权限。

如果备份整个宿主机，请一起保存部署目录、所有使用中的 Compose 文件、`docker/bootstrap/`、`accounts`、`postgres17`、`pg_owner`、`pg_client`、`rustfs_owner`、`rustfs_client` 和 `REIGN_DATA_DIR/rustfs/`。保留原权限和隐藏标记。做文件系统快照时应先停写并保证各卷一致。勿在仍有数据的实例执行 `docker compose down --volumes`。

在全新目录、独立项目名、空数据库和新桶中恢复到内置存储时，先生成配置并启动配套服务。下面命令使用新目录的默认项目名。确认项目名不会命中原部署，并保留源实例的 `issuer`、端口配置和额外签名公钥。

```sh
./reign-setup --storage builtin --data-dir /srv/reign-restored --prepare-only
docker compose up -d database storage-init
docker compose wait storage-init
docker compose up -d --wait database
docker compose ps -a
```

确认 `storage-init` 和 `storage-keys` 均以 0 退出，数据库和 RustFS 健康。此时不要启动 Reign，也不要运行 `init`。以已核验的备份路径替换下方示例。

```sh
backup_root=/srv/backups/reign
snapshot=reign-20261231T120000Z
docker compose run --rm -T --no-deps -v "$backup_root:/backup:ro" \
  reign verify-backup --input "/backup/$snapshot"
docker compose run --rm -T --no-deps -v "$backup_root:/backup:ro" \
  reign restore --input "/backup/$snapshot"
docker compose up -d --wait reign
docker compose exec -T reign /reign storage-check
```

恢复到外部 S3 时改用 `--storage external --prepare-only`，在部署端通过 `REIGN_S3_*` 或对应的 `_FILE` 注入目标端凭据，只需先启动数据库。旧 Portal 凭据、会话和授权不会恢复。重新签发入口，用管理员账号检查已安装组件、文件用量及代表性文件，确认恢复后再切换流量。

## 从 SQLite 离线迁移

旧 0.1 至 0.4 实例使用单独的 Unix Python 3.9+ 导出工具。这是唯一需要 SQLite 的迁移步骤。Reign、服务 SDK 和 Docker 运行镜像均只连接 PostgreSQL。旧服务包不能在新版启动。先确认产品已提供兼容旧数据的签名 v3 包，再决定停机窗口。

1. 停掉旧宿主和全部组件，保留原始卷快照、旧镜像、原 `issuer`、发布公钥和配置。确认没有其他写入者。用只读方式挂载旧数据目录，保留 WAL 和 `managed/`，不要只复制单个 db 文件。
2. 在受保护的工作目录执行导出。以下假设旧数据卷只读挂载在 `/mnt/old-reign`，工作目录在卷外。源码中使用 `scripts/migrate-sqlite.py`，离线发行包中使用 `bin/migrate-sqlite.py`。未建立 Route 身份的旧实例需补 `--issuer http://localhost:8780`，如有自定义库文件名可补 `--database-name old.sqlite3`。

```sh
umask 077
export_dir=/srv/reign-migration/export
sudo install -d -m 0700 /srv/reign-migration
sudo python3 -B bin/migrate-sqlite.py --source /mnt/old-reign --output "$export_dir"
# 允许容器内 UID 10001 读取刚导出的副本。勿改原卷属主
sudo chown -R 10001:10001 "$export_dir"
```

3. 准备新部署目录、新卷和空的 PostgreSQL 17 或 18 数据库，配置 `REIGN_DATABASE_URL`、S3、原 `issuer` 和签名公钥。保留新版 `state_dir` 配置，旧 `database` 和 `REIGN_DATABASE` 不能再使用。执行以下操作，勿先运行 `init`。

```sh
cd deploy
target="reign-import-$(date -u +%Y%m%d%H%M%S)"
docker compose -p "$target" run --rm --no-deps --pull never -T   -v "$export_dir:/legacy:ro" reign import-legacy --input /legacy
docker compose -p "$target" up -d --no-build --pull never --wait
docker compose -p "$target" exec -T reign /reign route-info
```

4. 重新创建管理入口。核对 Route 指纹、管理员、旧账号、Wasm 数据、日志和 `volume.migrate` 审计。旧会话、令牌、设备入口不再生效。旧组件以未安装状态保留归属与待迁移数据。按原发布者和服务 ID 逐一安装兼容旧格式、版本更高的 v3 签名包。比对表行、个人空间、文件数量及内容。先完成新实例的卷外备份与恢复演练，再处理受保护的迁移副本。

导出会读取 SQLite 私有副本，包括尚未合并的 WAL，并检查完整性。导出保留当前数据、账号、可用的身份根、配置密钥、诊断日志、日志策略、审计、Wasm、服务文件和业务表行。缓存、旧程序、旧恢复点历史以及会话凭据不导入。**导出内容包含敏感数据和解密密钥，目录摘要不提供保密性或来源认证。**

v2 的表行交付给新组件的 `public.reign_legacy_rows`。v1 仅支持按个人空间命名的单文件布局。未知布局或额外文件会拒绝导出，需由产品维护者先在副本中转换。不要为通过校验移除未知数据。失败后检查新库、新卷和存储端状态，保留旧实例。需要回退时先停新版，再用原镜像和原卷恢复。切换后产生的新写入不会自动同步回旧版。

## 恢复到新数据卷

复用原始部署配置和 `issuer`。在新项目的 `.env` 中填写指向独立空库的 `REIGN_DATABASE_URL` 和目标私有桶配置。清除当前终端中可能覆盖目标配置的旧环境变量。请勿先执行 `init`。含原生服务的快照必须匹配 OS 与架构，并提供原服务发布公钥。先确认旧实例已停止，避免同时使用同一身份运行两台服务器。示例复用上一节的 `backup_root` 和 `snapshot`，用新 Compose 项目名创建独立账号卷。原卷保留，不能覆盖已有账号库、卷标识或 `managed/`。不要仅靠切换项目名切换数据库。

```sh
docker compose stop reign
target="reign-recovered-$(date -u +%Y%m%d%H%M%S)"
docker compose -p "$target" run --rm --no-deps --pull never -T \
  -v "$backup_root:/backup:ro" reign verify-backup --input "/backup/$snapshot"
docker compose -p "$target" run --rm --no-deps --pull never -T \
  -v "$backup_root:/backup:ro" reign restore --input "/backup/$snapshot"
docker compose -p "$target" up -d --no-build --pull never --wait
docker compose -p "$target" exec -T reign /reign health
```

如果启用了[在线可信目录](deployment.md#在线可信目录)，同时恢复原账号库、密钥、目录监听和稳定域名。开放访问前核对备份之后新增或撤销的设备，重新执行所需的 `route-directory grant` 与 `revoke`。在时钟已同步的新实例上执行 `docker compose exec -T reign /reign route-directory publish --address "$CURRENT_ROUTE_URI" --refresh` 使旧缓存失效。客户端仍会拒绝低于本地已接受版本的记录，切勿删除其版本记录来绕过检查。

重新签发管理入口。下面的地址仅适用于 Docker 与入口在同机、Route 映射为 8788 的部署。跨设备时用管理设备可达的私网地址和实际 Route 端口。

```sh
umask 077
docker compose -p "$target" exec -T reign /reign portal-create restored-admin \
  --management --address 127.0.0.1:8788 > restored-admin.portal
```

用新入口登录，检查用户及角色、服务在线状态、业务样本和 `volume.restore` 审计记录。核查备份时间点以后曾撤销的用户与产品内设备授权，完成复核后再开放访问。后续运维继续使用新项目名。不要对原项目执行删除数据卷的命令。

原生部署使用相同子命令。将配置文件路径传给 `reign --config /path/to/reign.toml`。新配置指向空卷，保持登录地址不变。
