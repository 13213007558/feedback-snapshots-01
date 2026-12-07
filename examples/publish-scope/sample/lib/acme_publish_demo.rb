# frozen_string_literal: true

# 示例库：演示 YARD 在 internal / public 两种发布范围下的产物差异。
#
# 发布配置见 examples/publish-scope/publish.yml，驱动见 publish.rb。
module Acme
  # 对外公开的商品目录对象。
  #
  # 部署与回滚步骤见 {公开部署指南}[attachments/docs/public-deploy.txt]。
  #
  # 公开架构图：
  #
  # ![公开架构图](attachments/images/public-diagram.png)
  #
  # 共用横幅（internal/public 共用同一规范源）：
  #
  # ![共用横幅](attachments/images/shared-banner.png)
  #
  # 下面这条链接指向仅限内部的运行手册。公开构建虽然通过 --no-private
  # 隐藏了内部对象页，但本公开页面仍可能残留该引用，必须由发布配置的
  # 引用治理阶段移除：
  #
  # {内部运行手册}[attachments/docs/internal-runbook.txt]
  class PublicCatalog
    # 返回在售商品名称。
    # @return [Array<String>] 商品名称列表
    def products
      ['widget', 'gadget', 'gizmo']
    end
  end

  # 内部审计对象。
  #
  # 它带 @private 标签：public 范围给 yardoc 传 --no-private 后，
  # 本对象不会生成 HTML 页面；internal 范围（不传该选项）则照常生成。
  #
  # 内部控制台截图：
  #
  # ![内部控制台](attachments/images/internal-console.png)
  #
  # 完整运行手册：{内部应急运行手册}[attachments/docs/internal-runbook.txt]
  #
  # @private
  class InternalAudit
    # 记录一条内部审计事件。
    # @param event [String] 事件描述
    # @return [Boolean] 是否记录成功
    def record(event)
      true
    end
  end
end
