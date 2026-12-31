export const ROUTING_PRESET_BYPASS = `# 局域网与回环直连
ip:127.0.0.0/8,direct
ip:10.0.0.0/8,direct
ip:172.16.0.0/12,direct
ip:192.168.0.0/16,direct
ip:169.254.0.0/16,direct
# GeoIP / GeoSite 规则集（绕过大陆：私有地址与国内 IP / 域名直连；需「更新规则集」，未下载时退回下方静态列表）
geoip:private,direct
geoip:cn,direct
geosite:private,direct
geosite:cn,direct
# 国内常见域名直连（静态回退）
domain:cn,direct
domain:baidu.com,direct
domain:qq.com,direct
domain:weixin.qq.com,direct
domain:tencent.com,direct
domain:taobao.com,direct
domain:tmall.com,direct
domain:alipay.com,direct
domain:alicdn.com,direct
domain:aliyun.com,direct
domain:aliyuncs.com,direct
domain:jd.com,direct
domain:163.com,direct
domain:126.com,direct
domain:bilibili.com,direct
domain:hdslb.com,direct
domain:zhihu.com,direct
domain:weibo.com,direct
domain:sina.com.cn,direct
domain:sohu.com,direct
domain:douyin.com,direct
domain:bytedance.com,direct
domain:toutiao.com,direct
domain:iqiyi.com,direct
domain:youku.com,direct
domain:meituan.com,direct
domain:xiaomi.com,direct
domain:huawei.com,direct
domain:12306.cn,direct
domain:gov.cn,direct
domain:edu.cn,direct`;

export const ROUTING_PRESET_BLACKLIST = `# 黑名单模式：列出的目标走代理 / 阻止，其余直连（需要 GeoIP / GeoSite 规则集）
geosite:gfw,proxy
geosite:category-ads-all,block
geoip:private,direct`;

export const ROUTING_PRESET_ADS = `# 常见广告域名拦截
keyword:doubleclick,block
keyword:googlesyndication,block
keyword:googleadservices,block
keyword:ads,block
domain:adservice.google.com,block`;

export const ROUTING_PRESET_CN = `# 国内常见域名直连（绕过大陆）
domain:cn,direct
domain:baidu.com,direct
domain:qq.com,direct
domain:weixin.qq.com,direct
domain:tencent.com,direct
domain:taobao.com,direct
domain:tmall.com,direct
domain:alipay.com,direct
domain:alicdn.com,direct
domain:aliyun.com,direct
domain:aliyuncs.com,direct
domain:jd.com,direct
domain:163.com,direct
domain:126.com,direct
domain:bilibili.com,direct
domain:hdslb.com,direct
domain:zhihu.com,direct
domain:weibo.com,direct
domain:sina.com.cn,direct
domain:sohu.com,direct
domain:douyin.com,direct
domain:bytedance.com,direct
domain:toutiao.com,direct
domain:iqiyi.com,direct
domain:youku.com,direct
domain:meituan.com,direct
domain:xiaomi.com,direct
domain:huawei.com,direct
domain:12306.cn,direct
domain:gov.cn,direct
domain:edu.cn,direct`;

export const ROUTING_MODE_LABEL: Record<string, string> = {
  bypass: "绕过大陆",
  blacklist: "黑名单",
  global: "全局",
};

export const ROUTING_MODE_DESC: Record<string, string> = {
  bypass: "未命中规则走代理（白名单：局域网/国内直连）",
  blacklist: "未命中规则走直连（黑名单：列出的目标走代理/阻止）",
  global: "全部流量走代理，不应用路由规则",
};

export function normalizeRoutingMode(mode: string | undefined): "bypass" | "blacklist" | "global" {
  if (mode === "blacklist" || mode === "global") return mode;
  return "bypass";
}
