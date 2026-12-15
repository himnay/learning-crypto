# Vault for running caas-server locally. Server mode, so its data survives a restart, unlike the image's
# default dev mode, which keeps everything in memory. vault/init.sh initialises and unseals it.

ui            = true
api_addr      = "http://127.0.0.1:8200"
cluster_addr  = "http://127.0.0.1:8201"

# Raft (integrated storage) is Vault's recommended backend; with it, mlock is best left off.
disable_mlock = true

storage "raft" {
  path    = "/vault/file"
  node_id = "caas-vault"
}

# Plain HTTP inside Docker. docker-compose.yml publishes the port on 127.0.0.1 only.
listener "tcp" {
  address     = "0.0.0.0:8200"
  tls_disable = true
}
