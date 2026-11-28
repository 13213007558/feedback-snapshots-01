.. _password_unicode_deployment:

==========================================================
口令 Unicode 归一化：取值链路核查与可暂停/回退部署方案
==========================================================

:适用版本: Flask-Security 5.9.x（本仓库实测版本 5.9.3）
:配置开关: ``SECURITY_PASSWORD_NORMALIZE_FORM``，默认 ``"NFKD"``，设为 ``None`` 关闭
:文档约定: 全文示例只使用合成字符，不含任何真实口令

.. note::

   本文把三件互相独立的事情分开陈述，请勿混为一谈：

   1. **摘要能否更新** —— 数据库里的口令摘要是否会被改写；
   2. **会话是否发放** —— 本次请求是否调用 ``login_user`` 建立登录会话；
   3. **对用户可见的提醒** —— 表单错误、flash 消息或邮件等用户能看到的反馈。

.. contents:: 内容
   :local:

一、取值链路核查（注册 → 登录 → 摘要更新）
==========================================

归一化只发生在表单/工具层，哈希函数本身不做任何 Unicode 处理。

1.1 注册与改密（写入路径）
--------------------------

* ``RegisterFormV2.validate`` / ``ConfirmRegisterForm.validate`` 调用
  ``_security.password_util.validate(password, True, ...)``，其内部先
  ``normalize`` 再做长度、泄露、复杂度校验，并把**归一化后的值回写到
  ``form.password.data``**：
  ``flask_security/forms.py:966``、``flask_security/forms.py:843``。
* ``register_user`` 随后对回写后的值调用 ``hash_password`` 入库，因此落库摘要
  绑定的是归一化结果，而不是浏览器提交的原始码点序列：
  ``flask_security/registerable.py:49``。
* 重置 ``ResetPasswordForm``（``flask_security/forms.py:1020``）、
  改密 ``ChangePasswordForm``（``flask_security/forms.py:1067`` 与
  ``flask_security/forms.py:1076``）遵循同一约定：旧口令先 ``normalize``
  再比对，新口令走 ``validate`` 后回写归一化值。
* CLI ``flask users create`` 同样从表单取归一化结果再哈希：
  ``flask_security/cli.py:171``。
* 直接调用 ``datastore.create_user(password=...)`` 的旁路**不会**归一化，
  文档明确要求调用方先自行 ``password_util.validate``：
  ``flask_security/datastore.py:427``。审计时需排查此类旁路与自定义表单。

1.2 登录与再认证（比对路径）
----------------------------

* 普通登录 ``LoginForm.validate`` 在查到用户、确认存在口令摘要后，先
  ``self.password.data = password_util.normalize(...)``，再调用
  ``user.verify_and_update_password(...)``：
  ``flask_security/forms.py:669``。
* 再认证 ``VerifyForm``（``flask_security/forms.py:773``）、
  统一登录 ``UnifiedSigninForm`` 的 password 方法
  （``flask_security/unified_signin.py:211``）同样先归一化再比对。
* 归一化实现是 ``unicodedata.normalize(cf, password)``；配置为 ``None``
  时为恒等函数，原样返回：``flask_security/password_util.py:45``。

1.3 摘要更新的唯一触发条件
--------------------------

``verify_and_update_password`` 只在 **passlib 判定当前摘要算法需要升级**
（``_pwd_context.needs_update(...)`` 为真）时才重写摘要：
``flask_security/utils.py:442``。

* 归一化形式的变化**不在** ``needs_update`` 的判断范围内。也就是说，切换
  ``SECURITY_PASSWORD_NORMALIZE_FORM`` 本身不会触发任何摘要重写。
* 重哈希使用的是传入的（已归一化）值，经 ``hash_password`` 重新派生，
  并 ``_datastore.put(user)``；session 型 datastore 由视图的
  ``after_this_request(_view_commit)`` 负责提交。
* 双哈希（默认 HMAC+KDF）场景下，HMAC 在 ``verify_and_update_password``
  内部对“已经归一化的字符串”计算（``flask_security/utils.py:433``），
  因此归一化与 HMAC 的先后顺序固定为：先归一化、后 HMAC、再 KDF。

1.4 会话发放与失败处理
----------------------

* 表单 ``validate`` 返回 ``True`` 后，视图才调用
  ``login_user(...)`` 写入 session（``fs_paa`` 等）并发送
  ``identity_changed`` / ``user_authenticated`` 信号：
  ``flask_security/views.py:206``、``flask_security/utils.py:201``。
* 口令不匹配时仅 ``track_failed_authn("password")`` + 字段错误
  ``INVALID_PASSWORD``，**不发放会话、不改动摘要**：
  ``flask_security/forms.py:670``。
* 注册成功的自动登录受 ``confirmable`` / ``LOGIN_WITHOUT_CONFIRMATION``
  控制（``flask_security/views.py:375``）；重置后是否自动登录受
  ``AUTO_LOGIN_AFTER_RESET`` 控制（``flask_security/views.py:710``）。
* 框架没有“因归一化导致不匹配”的专门提示，用户只能看到通用的
  ``INVALID_PASSWORD``；需要差异化提醒时，应订阅
  ``user_failed_authn`` 信号（``flask_security/signals.py:21``）自行实现。

二、合成字符示例（无真实口令）
================================

约定两个等价输入（均为合成数据，长度满足默认 8 位下限）：

* 合成形态 ``S = "abcⅧ1234"``，其中 ``Ⅷ`` 是单码位 ``U+2167``
   ROMAN NUMERAL EIGHT；
* 分解形态 ``D = "abcVIII1234"``，即 ``NFKC/NFKD`` 把 ``Ⅷ`` 兼容分解为
  ASCII ``VIII`` 后的序列。

归一化关系（标准库实测）::

    unicodedata.normalize("NFKD", "abcⅧ1234") == "abcVIII1234"   # True
    "abcⅧ1234" == "abcVIII1234"                                  # False（原始码点不同）

下面三个场景均已用仓库自带环境端到端验证（内存 datastore +
``pbkdf2_sha256``），每个场景按三个维度分别给出结论。

场景 1：新注册（部署后，NFKD 开启）
-----------------------------------

注册提交 ``S``，表单把字段值改写为 ``D`` 后再哈希入库。

* **摘要能否更新**：入库摘要绑定 ``D``；登录时无论输入 ``S`` 还是 ``D``，
  归一化后都是 ``D``，均可验证通过。算法未过期时 ``needs_update`` 为假，
  摘要**不发生**重写（实测哈希值前后不变）。
* **会话是否发放**：注册视图校验通过即 ``login_user(authn_via=["register"])``
  发放会话（未启用 confirmable 时）；实测注册后立即访问受保护探针返回
  已认证身份，响应带 ``session`` cookie。
* **用户可见提醒**：注册流程无归一化相关提示；用户无感知。若启用
  confirmable，则改为发确认邮件、不自动登录。

场景 2：旧用户首次验证（历史摘要在归一化关闭/不同形式下产生）
--------------------------------------------------------------

历史库中的摘要是在 ``PASSWORD_NORMALIZE_FORM = None`` 时对**原始码点**
``S`` 直接哈希得到的；部署 NFKD 后，登录输入先被改写为 ``D``。

* **摘要能否更新**：``D`` 与历史摘要绑定的 ``S`` 不是同一字符串，
  ``_pwd_context.verify`` 返回假，**验证失败、摘要保持不变**
  （实测两种输入均为 False，哈希值不变）。反之，若历史用户当初用 ``D``
  注册，则部署后用 ``S`` 登录可通过；此时算法若未过期，摘要同样**不更新**。
  仅当摘要算法本身被列入 ``DEPRECATED_PASSWORD_SCHEMES`` 时，才会在验证
  通过后顺带重哈希——这是算法升级机制，与归一化无关（实测
  ``sha256_crypt → pbkdf2_sha256`` 会触发，纯形式差异不会触发）。
* **会话是否发放**：验证失败时视图层不会调用 ``login_user``，实测
  ``POST /login`` 返回 400（JSON）或重新渲染登录表单（表单），
  **不发放** ``session`` cookie，探针仍为匿名。
* **用户可见提醒**：仅通用 ``INVALID_PASSWORD``（JSON 的
  ``field_errors.password``；表单的字段错误）。框架不会告诉用户“因为
  字符归一化不匹配”。受影响用户的自助恢复路径是忘记密码/重置——重置走
  1.1 的新写入路径，重置后摘要即绑定归一化值。

场景 3：回退（配置改回 ``None``，数据库不动）
----------------------------------------------

把 ``SECURITY_PASSWORD_NORMALIZE_FORM`` 改回 ``None`` 即恢复恒等归一化，
无需数据迁移；历史摘要原样保留。

* **摘要能否更新**：回退本身不写库。历史用户用原始 ``S`` 登录重新通过
  （实测 True）；场景 1 中在 NFKD 下注册、摘要绑定 ``D`` 的用户，必须输入
  ``D`` 才能通过，输入 ``S`` 反而失败——即回退会改变“哪种码点序列能登录”，
  但不会修复或重写任何摘要。
* **会话是否发放**：与普通登录完全一致——验证通过才发放会话，失败不发放。
  回退不影响会话机制本身。
* **用户可见提醒**：仍只有通用登录成功/失败反馈，无“已回退”提示。
  回退期间新注册的账号会再次绑定未归一化的原始值，未来重新启用归一化时
  会重现场景 2，因此回退窗口应尽量短，并避免在窗口内引导改密。

三、可暂停与回退的部署方案
==========================

3.1 开关与发布单元
------------------

* 唯一行为开关是 ``SECURITY_PASSWORD_NORMALIZE_FORM``：
  ``"NFKD"``（默认）/ 其他合法形式 / ``None``（关闭）。它在
  ``Security.init_app`` 时读入，改配置后重启进程生效，不涉及数据库结构。
* 建议把该值放入环境变量或集中配置，确保所有 web/worker/CLI 进程使用
  同一取值；CLI 建号也走表单归一化，配置不一致会制造旁路摘要。
* 若应用通过 ``password_util_cls`` 自定义了 ``PasswordUtil``，需确认其
  ``normalize`` 同样尊重该配置，否则开关对自定义实现无效。

3.2 分阶段步骤
--------------

1. **审计旁路**：盘点所有直接 ``create_user(password=...)``、自定义登录/
   注册表单、直接调用 ``hash_password`` 的位置，统一改为先走
   ``password_util.validate`` / ``normalize``。
2. **备份与基线**：备份用户表；记录当前 ``PASSWORD_HASH``、
   ``DEPRECATED_PASSWORD_SCHEMES``，避免把“归一化上线”与“算法淘汰升级”
   两个会改写摘要的变更混在同一次发布。
3. **灰度开启**：先在预发用合成字符账号验证场景 1–3；生产可按节点/租户
   滚动开启 NFKD，开启期间监控 ``user_failed_authn`` 信号与登录失败率。
4. **暂停（保持开启但停止扩大影响）**：冻结一切强制改密/批量重置动作，
   避免在判定受影响人群前产生更多形态混杂的摘要；登录链路保持只读。
5. **回退**：将配置改为 ``None`` 并重启全部进程即可立即恢复旧行为，
   无需回滚数据库。回退窗口内暂停“改密/重置”引导，防止新的未归一化摘要
   再次累积。
6. **重新启用前的清理**：对场景 2 中受影响的用户，通过忘记密码/重置流程
   自然迁移（重置即按新归一化重写摘要），或在确认本人身份后引导改密；
   不要尝试凭旧摘要反推并重写——摘要不可逆，且框架不会自动做这种迁移。

3.3 监控与用户沟通建议
----------------------

* 监控：订阅 ``user_failed_authn`` 统计失败率突增；可在信号处理函数中
  额外记录“原始输入与归一化输入是否不同”的布尔标记（**不要记录口令
  本身或其归一化值**），用于估算受影响规模。
* 提醒策略：框架层只有通用 ``INVALID_PASSWORD``；如需对受影响用户给出
  专门文案，应在信号处理或自定义表单中实现，引导走重置流程，邮件/站内信
  中同样不得包含口令或其片段。
* 测试缺口：当前仓库测试中没有任何用例覆盖
  ``SECURITY_PASSWORD_NORMALIZE_FORM``（``tests/`` 下无引用），建议补充
  注册等价码点互通、历史摘要不匹配、回退行为三类回归测试后再上线。

四、速查表
==========

==================  =========================  =========================  =========================
维度                场景 1 新注册（NFKD）      场景 2 旧用户首登          场景 3 回退（None）
==================  =========================  =========================  =========================
摘要能否更新        绑定归一化值；算法未过期   验证失败则不动；仅算法      不写库；能登录的码点
                    则不重写                   过期才顺带重哈希           形态随之切换
会话是否发放        校验通过即发放             失败不发放                 通过才发放，失败不发放
用户可见提醒        无归一化提示               仅通用 INVALID_PASSWORD，   无专门回退提示
                                               引导走重置
==================  =========================  =========================  =========================
