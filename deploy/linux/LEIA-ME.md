# rd_server no Linux (Ubuntu 22.04/24.04)

O `rd_server` é um único executável que só depende da libc. Não precisa de
Docker, banco de dados nem proxy: os PCs falam TCP direto com ele.

## 1. Compilar (no WSL ou em qualquer Ubuntu)

Precisa de `gcc`, `cmake` e `ninja` (sem sudo: `uv tool install cmake ninja`).

```sh
cmake --preset linux-release
cmake --build --preset linux-release
ctest --preset linux-release          # 12 suites, inclusive o servidor por 127.0.0.1
# resultado: build/linux-release/rd_server
```

Compile numa versão do Ubuntu igual ou MAIS ANTIGA que a do servidor: o
binário usa a libc do sistema, e uma libc mais nova no build pode não rodar
numa máquina mais velha (o contrário funciona).

## 2. Instalar no servidor

```sh
scp -P 1157 build/linux-release/rd_server deploy/linux/rd-server.service usuario@servidor:~
ssh -p 1157 usuario@servidor

sudo install -m 0755 ~/rd_server /usr/local/bin/rd_server
sudo install -m 0644 ~/rd-server.service /etc/systemd/system/rd-server.service
sudo systemctl daemon-reload
sudo systemctl enable --now rd-server      # sobe agora e a cada boot
sudo ufw allow 47080/tcp comment 'RDesk relay'
```

Conferir:

```sh
systemctl status rd-server                 # "active (running)"
journalctl -u rd-server -f                 # log ao vivo (online/offline/relay)
ss -ltn | grep 47080                       # escutando
```

Na primeira execução ele cria a chave do servidor em
`/var/lib/rd-server/identity.bin` (só o serviço lê). **Faça backup desse
arquivo** e não o coloque no git: quando os clientes passarem a fixar a chave
do servidor, perder esse arquivo obriga a reconfigurar todos os PCs.

## 3. Rede (FortiGate)

VIP / encaminhamento de porta: TCP **47080** no IP público → `10.100.39.48:47080`,
com uma política WAN → LAN permitindo esse VIP. Sem inspeção SSL nessa
política (o conteúdo já é TLS 1.3 de ponta a ponta entre os PCs).

Não use o proxy Nginx (HTTP) na frente: o RDesk não é HTTP, e um proxy TCP
esconderia o IP real dos PCs (que o servidor usa nos logs e vai precisar
para a conexão direta entre PCs no futuro).

Nos RDesk, na engrenagem: `186.227.200.26` (ou um nome DNS apontando para ele).

## Atualizar

```sh
sudo install -m 0755 ~/rd_server /usr/local/bin/rd_server
sudo systemctl restart rd-server           # os hosts reconectam sozinhos em segundos
```

## Remover

```sh
sudo systemctl disable --now rd-server
sudo rm /etc/systemd/system/rd-server.service /usr/local/bin/rd_server
sudo systemctl daemon-reload
sudo ufw delete allow 47080/tcp
# a chave fica em /var/lib/private/rd-server (apague só se não for mais usar)
```
