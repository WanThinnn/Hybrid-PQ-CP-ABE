# Isolated test service only. Keeps Vault's default request/entry size limits.
# Large CoverCrypt authority setup can legitimately exceed Vault's default 90s
# request duration, so extend only the disposable integration-test listener.
disable_mlock = true
api_addr = "http://127.0.0.1:8200"
cluster_addr = "https://127.0.0.1:8201"
storage "raft" {
  path = "/tmp/hcpabe-raft-test"
  node_id = "isolated-test"
}
listener "tcp" {
  address = "0.0.0.0:8200"
  tls_disable = true
  max_request_duration = "5m"
}
