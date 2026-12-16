# Домашнее задание «Защита сети»

**Студент:** Чернецов Артем
**GitHub:** [CherNetSs](https://github.com/CherNetSs)

## Стенд VMware Workstation Pro

```text
Kali Linux (eth0)          VMware LAN Segment          Ubuntu Server 24.04 (ens192)
192.168.250.10/24  ─────────── SecurityLab ───────────  192.168.250.30/24
2 vCPU, 4 ГиБ                                          2 vCPU, 2 ГиБ
Клиент для проверок                                    Suricata, Fail2Ban, OpenSSH
```

У каждой ВМ один сетевой интерфейс в `SecurityLab`. Во время проверок маршрутов по умолчанию не было. Ubuntu подготовлена на отдельной ВМ из официального OVA с проверкой SHA-256. Временный NAT использовался при установке пакетов и отключён до подключения Ubuntu к лабораторному сегменту. Перед назначением `192.168.250.30` Kali получила ответ ARP от контрольного соседа и не получила ответов за `.30`. Созданы и подтверждены снимки `Before-Network-Defense` для обеих ВМ. [Формат Ubuntu OVA](https://ubuntu.com/docs/public-images/public-images-reference/artifacts/)

| ВМ | Проверенные пакеты |
| --- | --- |
| Kali | Nmap `7.99+dfsg-1kali1`, Hydra `9.7-1` |
| Ubuntu | Suricata `7.0.3`, Fail2Ban `1.0.2`, OpenSSH `9.6p1` |

```bash
ip -br -4 addr
ip -4 route
dpkg-query -W nmap hydra                  # Kali
dpkg-query -W suricata fail2ban openssh-server  # Ubuntu
ping -n -c 3 -W 1 192.168.250.30          # Kali
```

Три из трёх ICMP-запросов получили ответ. После разрешённого SSH-входа учебная учётная запись вернула `netdef-test`, имя защищаемой машины — `ubuntu-defense`.

## Задание 1. Сетевая разведка

**Статус — частично выполнено.** Проверены интерфейс наблюдения, работа Suricata и видимость обычного ICMP и SSH. Прогоны Nmap ACK, TCP Connect, SYN и определения версий служб не выполнялись, поэтому фактических результатов этих четырёх прогонов нет. Единственный проверенный слушающий TCP-сервис Ubuntu — OpenSSH на `192.168.250.30:22`. Порт подтверждён локально через `ss`, версия — из установленного пакета.

| Режим | Как интерпретируется результат |
| --- | --- |
| ACK | Ответ RST показывает, что пакет дошёл и получил ответ. По этому ответу нельзя различить открытый и закрытый порт. Отсутствие ответа может указывать на фильтрацию. |
| TCP Connect | Успешное установление TCP-соединения подтверждает доступность слушающего сервиса. В зависимости от сервиса соединение может отразиться в его журнале. |
| SYN | SYN/ACK указывает на готовность принять соединение, RST обычно означает закрытый порт. Отсутствие ответа само по себе не подтверждает наличие службы. |
| Определение версий | Сервис классифицируется по ответам прикладного уровня. Видимость и точность зависят от протокола и возвращаемых данных. |

Suricata слушала `ens192` через отдельную службу `netology-suricata.service`. Для воспроизводимой проверки использовался локальный набор из двух правил для ICMP Echo Request и SSH-потока от Kali к Ubuntu. Эти правила подтверждают видимость трафика по интерфейсу. Обнаружение разведки стандартным набором правил этим опытом не проверялось.

```bash
sudo suricata -T -c /etc/suricata/suricata.yaml -S /etc/suricata/netology.rules
systemctl is-active ssh fail2ban netology-suricata
sudo ss -nltp '( sport = :22 )'
sudo fail2ban-client status sshd
sudo jq -r 'select(.event_type=="alert") | [.proto,.alert.signature] | @tsv' \
  /var/log/suricata/netology/eve.json | sort -u
```

До проверки неверного входа Suricata показала `NETOLOGY LAB ICMP echo request` и `NETOLOGY LAB encrypted SSH flow`. Fail2Ban показывал `Total failed: 0` и `Currently banned: 0`. Jail `sshd` работает с журналом авторизации. Сетевой обмен, который не создаёт подходящей записи об отказе входа, не увеличивает его счётчик.

![Интерфейс Ubuntu, слушающий SSH, состояние Fail2Ban и два события Suricata](screenshots/01-suricata-and-services.png)

## Задание 2. Защита SSH

**Статус — защита проверена, автоматический подбор не выполнялся.** Hydra установлен на Kali. Для проверки создал отдельную учётную запись `netdef-test`, ограничил вход адресом Kali и использовал заведомо неверный ввод в одном запросе на каждом этапе диагностики. Успешные входы до и после проверки выполнялись лабораторным ключом.

Файл `/etc/fail2ban/jail.d/netology-sshd.local` задаёт настройки jail. Исходный `jail.conf` не редактировался.

```ini
[sshd]
enabled = true
port = 22
filter = sshd
backend = systemd
banaction = iptables-multiport
maxretry = 1
findtime = 60
bantime = 300
```

Первый отказ отразился в журнале SSH и счётчике Fail2Ban. Служба ещё работала с исходным порогом в пять попыток. После перезапуска проверил действующее значение `maxretry = 1`. При одном следующем контрольном отказе журнал зарегистрировал `Failed password`, Fail2Ban — `Found` и `Ban 192.168.250.10`. В цепочке `f2b-sshd` появилось правило `REJECT` для этого адреса. Обычная попытка входа по ключу с Kali получила `Connection refused`.

```bash
sudo fail2ban-client -t
sudo systemctl restart fail2ban
sudo fail2ban-client get sshd maxretry
sudo journalctl -u ssh.service -b --no-pager
sudo fail2ban-client status sshd
sudo iptables -S f2b-sshd
sudo fail2ban-client set sshd unbanip 192.168.250.10
```

![Запись Failed password, бан адреса Kali и фактическое правило iptables](screenshots/02-fail2ban-ban.png)

Журнал OpenSSH и EVE удалось сопоставить по исходному TCP-порту `58402`. Suricata зафиксировала поток SSH, а причина выхода из сессии появилась только в журнале OpenSSH. Содержимое аутентификации не читается из зашифрованного сетевого трафика.

![Сопоставление записи OpenSSH и событий EVE для одного TCP-потока](screenshots/05-suricata-ssh-flow.png)

После `unbanip` появился `Unban 192.168.250.10`. Счётчик текущих блокировок вернулся к нулю, повторный вход по ключу прошёл.

![Разбан и успешная авторизация по ключу в журнале OpenSSH](screenshots/03-access-restored.png)

![Терминал Kali: отказ подключения во время блокировки и рабочий доступ после неё](screenshots/04-kali-connectivity.png)
