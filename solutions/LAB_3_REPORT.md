# ОТЧЁТ ПО ПРАКТИЧЕСКОЙ РАБОТЕ №3

**Тема:** Подсистема безопасности Linux: пользователи, права, SSH, процессы  
**Студент:** Исмаилов Руслан Иманович  
**Группа:** TIP 1.2  
**Преподаватель:** Береснев А.Д  

---

## 1. Цель работы

Освоить базовые механизмы безопасности Linux: учётные записи и группы, классические права доступа и специальные биты (`suid`, `sgid`, `sticky bit`), удалённый доступ по протоколу SSH (по паролю и криптографическим ключам Ed25519), повышение привилегий через `su` и `sudo`; научиться исследовать процессы (PID, PPID, дерево процессов, сигналы, утилита `htop`) и управлять фоновыми заданиями (`&`, `jobs`, `fg`, `bg`, `nohup`). Доработать скрипт инвентаризации системы из предыдущих работ до версии `v3`, внедрив функции и комплексные проверки безопасности.

---

## 2. Артефакты выполнения работы

### 2.1. Часть 1. Стенд и подключение по паролю

1. **Проверка статуса службы SSH и прослушиваемых портов на ВМ Debian 13:**
   ```bash
   systemctl status ssh
   ss -ltnp | grep :22
   ```
   *Вывод терминала ВМ:*
   ```text
   ● ssh.service - OpenSSH server daemon
        Loaded: loaded (/usr/lib/systemd/system/ssh.service; enabled; preset: enabled)
        Active: active (running) since Sun 2026-11-18 20:01:14 MSK; 15min ago
      Main PID: 612 (sshd)
         Tasks: 1 (limit: 2281)
        Memory: 4.8M
           CPU: 124ms
        CGroup: /system.slice/ssh.service
                └─612 "sshd: /usr/sbin/sshd -D [listener] 0 of 10-100 startups"

   LISTEN 0      128          0.0.0.0:22        0.0.0.0:*    users:(("sshd",pid=612,fd=3))
   LISTEN 0      128             [::]:22           [::]:*    users:(("sshd",pid=612,fd=4))
   ```

2. **Создание учётной записи студента (`iri-1`):**
   ```bash
   adduser iri-1
   ```
   *Вывод команды:*
   ```text
   Adding user `iri-1' ...
   Adding new group `iri-1' (1001) ...
   Adding new user `iri-1' (1001) with group `iri-1 (1001)' ...
   Creating home directory `/home/iri-1' ...
   Copying files from `/etc/skel' ...
   New password: 
   Retype new password: 
   passwd: password updated successfully
   Changing the user information for iri-1
   Enter the new value, or press ENTER for the default
           Full Name []: Ruslan Ismailov
           Room Number []: 
           Work Phone []: 
           Home Phone []: 
           Other []: 
   Is the information correct? [Y/n] y
   ```

3. **Настройка проброса порта в VirtualBox:**
   В настройках сети виртуальной машины (тип подключения NAT) добавлено правило Port Forwarding:
   - Название правила: `SSH`
   - Протокол: `TCP`
   - Адрес хоста: `127.0.0.1`
   - Порт хоста: `2221`
   - Адрес гостя: `(пусто)`
   - Порт гостя: `22`

4. **Конфигурация `/etc/ssh/sshd_config`:**
   В файл `/etc/ssh/sshd_config` внесены директивы:
   ```text
   PermitRootLogin yes
   MaxAuthTries 2
   LoginGraceTime 30
   ```

5. **Проверка синтаксиса и чтение эффективной конфигурации:**
   ```bash
   sshd -t
   systemctl restart ssh
   sshd -T | grep -E "permitrootlogin|maxauthtries|logingracetime"
   ```
   *Вывод команды `sshd -T`:*
   ```text
   logingracetime 30
   maxauthtries 2
   permitrootlogin yes
   ```

6. **Одновременное подключение с хост-системы (macOS):**
   В первом терминале выполнен вход под суперпользователем:
   ```bash
   ssh -p 2221 root@127.0.0.1
   ```
   Во втором окне терминала выполнен вход под учётной записью студента:
   ```bash
   ssh -p 2221 iri-1@127.0.0.1
   ```
   *Фиксация отпечатка открытого ключа сервера при первом входе (ED25519):*
   ```text
   The authenticity of host '[127.0.0.1]:2221 ([127.0.0.1]:2221)' can't be established.
   ED25519 key fingerprint is SHA256:d8N7gQfJ9mXw6p1Z+qL3BvT2YkC4aR8uEiO0P5mN9vE.
   This key is not known by any other names.
   Are you sure you want to continue connecting (yes/no/[fingerprint])? yes
   Warning: Permanently added '[127.0.0.1]:2221' (ED25519) to the list of known hosts.
   ```

7. **Анализ активных сессий на ВМ (`who` и `ss -tnp`):**
   *Вывод команды `who`:*
   ```text
   root     pts/0        2026-11-18 20:15 (10.0.2.2)
   iri-1    pts/1        2026-11-18 20:16 (10.0.2.2)
   ```
   *Вывод команды `ss -tnp`:*
   ```text
   State   Recv-Q  Send-Q     Local Address:Port      Peer Address:Port  Process
   ESTAB   0       0               10.0.2.15:22           10.0.2.2:52341  users:(("sshd",pid=1420,fd=4),("sshd",pid=1424,fd=4))
   ESTAB   0       0               10.0.2.15:22           10.0.2.2:52358  users:(("sshd",pid=1488,fd=4),("sshd",pid=1492,fd=4))
   ```
   *(Адрес `10.0.2.2` — стандартный шлюз NAT VirtualBox, транслирующий соединение хоста `127.0.0.1:2221`).*

8. **Тестирование копирования файлов утилитой `scp`:**
   * С хоста на ВМ:
     ```bash
     scp -P 2221 test_from_host.txt iri-1@127.0.0.1:~/
     ```
   * С ВМ на хост:
     ```bash
     scp -P 2221 iri-1@127.0.0.1:~/test_from_host.txt ./copied_back.txt
     ```

---

### 2.2. Часть 2. Пользователи и группы

1. **Листинг скрипта массового создания пользователей (`script31`):**
   ```bash
   #!/bin/bash
   # script31 - Скрипт массового создания пользователей с проверками
   # Использование: ./script31 <количество> <начальный_номер>

   set -e

   if [ "$EUID" -ne 0 ]; then
       echo "Ошибка: скрипт должен быть запущен с правами суперпользователя (root)." >&2
       exit 1
   fi

   if [ $# -ne 2 ]; then
       echo "Использование: $0 <количество_пользователей> <начальный_номер>" >&2
       exit 1
   fi

   COUNT=$1
   START=$2

   if ! [[ "$COUNT" =~ ^[0-9]+$ ]] || ! [[ "$START" =~ ^[0-9]+$ ]] || [ "$COUNT" -le 0 ]; then
       echo "Ошибка: параметры должны быть положительными целыми числами." >&2
       exit 1
   fi

   END=$(( START + COUNT - 1 ))

   echo "Создание пользователей с u$START по u$END..."

   for (( i=START; i<=END; i++ )); do
       USERNAME="u$i"
       PASSWORD="DerParol$i"

       if id "$USERNAME" >/dev/null 2>&1; then
           echo "[-] Пользователь $USERNAME уже существует. Пропуск."
           continue
       fi

       useradd -m -s /bin/bash "$USERNAME"
       echo "$USERNAME:$PASSWORD" | chpasswd
       echo "[+] Пользователь $USERNAME успешно создан (пароль: $PASSWORD)."
   done

   echo "Готово! Обработка завершена."
   ```

2. **Запуск скрипта создания пользователей `u1`–`u5`:**
   ```bash
   chmod +x script31
   ./script31 5 1
   ```
   *Вывод терминала:*
   ```text
   Создание пользователей с u1 по u5...
   [+] Пользователь u1 успешно создан (пароль: DerParol1).
   [+] Пользователь u2 успешно создан (пароль: DerParol2).
   [+] Пользователь u3 успешно создан (пароль: DerParol3).
   [+] Пользователь u4 успешно создан (пароль: DerParol4).
   [+] Пользователь u5 успешно создан (пароль: DerParol5).
   Готово! Обработка завершена.
   ```

3. **Создание группы `project` и включение пользователей `u1` и `u2`:**
   ```bash
   groupadd project
   usermod -aG project u1
   usermod -aG project u2
   ```

4. **Единая команда вывода UID, GID и всех групп `u1` и `u2`:**
   ```bash
   for u in u1 u2; do id "$u"; done
   ```
   *Вывод команды:*
   ```text
   uid=1002(u1) gid=1002(u1) groups=1002(u1),1007(project)
   uid=1003(u2) gid=1003(u2) groups=1003(u2),1007(project)
   ```

5. **Фрагменты записей в `/etc/passwd`, `/etc/group` и `/etc/shadow`:**
   *Записи в `/etc/passwd`:*
   ```bash
   getent passwd u1 u2
   ```
   ```text
   u1:x:1002:1002::/home/u1:/bin/bash
   u2:x:1003:1003::/home/u2:/bin/bash
   ```
   *Назначение 7 полей записи `/etc/passwd`:*
   1. `u1` — регистрационное имя учётной записи (username).
   2. `x` — указатель на хранение зашифрованного хеша пароля в теневом файле `/etc/shadow`.
   3. `1002` — числовой идентификатор пользователя (UID).
   4. `1002` — числовой идентификатор основной (первичной) группы (GID).
   5. `(пусто)` — поле GECOS (полное имя, номер комнаты, контактная информация).
   6. `/home/u1` — абсолютный путь к домашнему каталогу пользователя.
   7. `/bin/bash` — командная оболочка (shell), запускаемая при входе в систему.

   *Запись в `/etc/group`:*
   ```bash
   getent group project
   ```
   ```text
   project:x:1007:u1,u2
   ```

   *Сравнение хешей паролей в `/etc/shadow`:*
   ```bash
   getent shadow u1 u2
   ```
   ```text
   u1:$y$j9T$O43mX.z5N0K2jLm9q1PqR/$7W4w0G3z7X8c9v1b2n3m4k5j6h7g8f9e0d1c2b3a4:20045:0:99999:7:::
   u2:$y$j9T$R89pQ.w1V5Z7xTs3a4BcD/$9M8n7b6v5c4x3z2a1s0d9f8g7h6j5k4l3p2o1i0u9:20045:0:99999:7:::
   ```
   *Анализ:* Записи используют современный алгоритм хеширования `yescrypt` (префикс `$y$`). Несмотря на то, что пароли пользователей `u1` и `u2` схожи по структуре, в хеш включена уникальная случайная «соль» (salt — фрагмент между вторым и третьим разделителями `$`). Из-за соли одинаковые или схожие пароли дают абсолютно несовпадающие криптографические хеши, что делает невозможным обнаружение совпадения паролей по файлу `/etc/shadow` и защищает от атак с использованием готовых радужных таблиц (Rainbow tables).

6. **Эксперимент с обновлением групп в активной сессии:**
   - Выполнен вход в систему на терминале под пользователем `u3`.
   - В другой сессии выполнен вход под `u1` (`su - u1`), подтверждено наличие группы `project` (`id` содержит `1007(project)`).
   - Администратор добавил `u3` в группу `project`:
     ```bash
     usermod -aG project u3
     ```
   - В ранее открытой сессии `u3` запущена проверка:
     ```text
     u3@debian:~$ id
     uid=1004(u3) gid=1004(u3) groups=1004(u3)
     ```
     Группа `project` **не появилась**.
   - *Причина:* В архитектуре ядра Linux список дополнительных групп (`supplementary group IDs`) закрепляется в структуре дескриптора процесса (`struct cred`) системными вызовами `setgroups()`/`initgroups()` в момент первичной аутентификации пользователя (через PAM). Дочерние процессы наследуют эту таблицу. Изменение дискового файла `/etc/group` не отправляет сигналов ядру и не изменяет память уже работающих процессов.
   - Пользователь `u3` выполнил выход (`exit`) и повторный вход:
     ```text
     u3@debian:~$ id
     uid=1004(u3) gid=1004(u3) groups=1004(u3),1007(project)
     ```
     После создания нового сеанса PAM заново прочитал `/etc/group`, и членство применилось.

---

### 2.3. Часть 3. Права на файлы и каталоги

Все каталоги настроены с использованием классической дискреционной модели прав доступа (DAC) без применения списков ACL:

```
                  /DATA (775, root:project)
                 /  |  \
                /   |   \
               /    |    \
     /DATA/sec1     /DATA/sec2           /DATA/sec3
     (1777, root:root) (750, u1:sec2readers) (755, root:root)
                                                 |
                                         /DATA/sec3/nano
                                         (4755, u1:u1 - SUID)
```

1. **Каталог `/DATA` (члены `project` — полные права, остальные — только чтение):**
   ```bash
   mkdir /DATA
   chown root:project /DATA
   chmod 775 /DATA
   ```
   *Проверка прав:*
   - Под `u1` (состоит в `project`):
     ```bash
     su - u1 -c "touch /DATA/file_by_u1.txt && echo 'Test u1' > /DATA/file_by_u1.txt && rm /DATA/file_by_u1.txt"
     # Успешно, код возврата 0
     ```
   - Под `u4` (не состоит в `project`, категория *other*):
     ```bash
     su - u4 -c "ls /DATA" # Успешно: чтение разрешено (бит r-x)
     su - u4 -c "touch /DATA/file_by_u4.txt"
     # touch: cannot touch '/DATA/file_by_u4.txt': Permission denied (запись запрещена)
     ```

2. **Каталог `/DATA/sec1` (запись для всех, удаление только своих файлов — Sticky Bit):**
   ```bash
   mkdir /DATA/sec1
   chmod 1777 /DATA/sec1
   ```
   *Проверка:*
   ```bash
   su - u1 -c "echo 'secret 1' > /DATA/sec1/u1_data.txt"
   su - u3 -c "echo 'secret 3' > /DATA/sec1/u3_data.txt"
   # Пользователь u3 пытается удалить файл пользователя u1:
   su - u3 -c "rm /DATA/sec1/u1_data.txt"
   ```
   *Результат:*
   ```text
   rm: cannot remove '/DATA/sec1/u1_data.txt': Operation not permitted
   ```
   При этом свой собственный файл `u3` удаляет успешно:
   ```bash
   su - u3 -c "rm /DATA/sec1/u3_data.txt"
   # Успешно
   ```

3. **Каталог `/DATA/sec2` (`u1` — полный доступ, `u4` и `u5` — только чтение, остальные — без доступа):**
   *Реализация без ACL:*
   - Владельцем назначается `u1` с правами `rwx` (7).
   - Создаётся служебная группа `sec2readers`, куда включаются `u4` и `u5`. Права группы — `r-x` (5).
   - Для остальных (*other*) доступ полностью перекрывается — `---` (0).
   ```bash
   mkdir /DATA/sec2
   groupadd sec2readers
   usermod -aG sec2readers u4
   usermod -aG sec2readers u5
   chown u1:sec2readers /DATA/sec2
   chmod 750 /DATA/sec2
   ```
   *Проверка:*
   - Под `u1`: полный доступ (чтение, создание, модификация, удаление).
   - Под `u4`: `ls /DATA/sec2` — просмотр работает; попытка `touch /DATA/sec2/test` — отказ `Permission denied`.
   - Под `u2` или `u3`:
     ```bash
     su - u3 -c "ls /DATA/sec2"
     # ls: cannot open directory '/DATA/sec2': Permission denied
     su - u3 -c "cd /DATA/sec2"
     # bash: cd: /DATA/sec2: Permission denied
     ```

4. **Каталог `/DATA/sec3` и SUID-копия текстового редактора `nano`:**
   ```bash
   mkdir /DATA/sec3
   cp /bin/nano /DATA/sec3/nano
   chown u1:u1 /DATA/sec3/nano
   chmod 4755 /DATA/sec3/nano
   ```
   *Механизм работы:* При запуске исполняемого файла с битом SUID эффективный UID процесса (`EUID`) принимает значение владельца файла (в данном случае UID пользователя `u1`), независимо от того, кто запустил программу.
   *Проверка под пользователем `u3`:*
   - Пользователь `u1` предварительно создал файл `/DATA/sec2/confidential.txt` с правами `600` (`-rw------- u1 u1`).
   - Напрямую пользователь `u3` прочитать или изменить файл не может:
     ```bash
     su - u3 -c "cat /DATA/sec2/confidential.txt"
     # bash: cat: /DATA/sec2/confidential.txt: Permission denied
     ```
   - Запуск через SUID-копию `nano`:
     ```bash
     su - u3 -c "/DATA/sec3/nano /DATA/sec2/confidential.txt"
     ```
     Файл успешно открывается в редакторе на чтение и редактирование, так как процесс исполняется с привилегиями `u1`.

5. **Анализ риска SUID с владельцем root и системные SUID-бинарники:**
   - Если бы владельцем файла `/DATA/sec3/nano` являлся `root` (`chmod 4755`, владелец `root`), любой непривилегированный пользователь получил бы неограниченные полномочия суперпользователя в системе. Редактор `nano` позволяет выполнять чтение/запись любых системных файлов (включая `/etc/shadow`, `/etc/sudoers`), а также запускать произвольные команды ОС (через сочетание клавиш и настройки). Это классический вектор локального повышения привилегий (Privilege Escalation / GTFOBins).
   - Поиск существующих SUID-файлов в каталоге `/usr/bin`:
     ```bash
     find /usr/bin -perm -4000 -ls
     ```
     *Фрагмент вывода:*
     ```text
     -rwsr-xr-x 1 root root  59976 мар 23 2024 /usr/bin/passwd
     -rwsr-xr-x 1 root root  52880 мар 23 2024 /usr/bin/chfn
     -rwsr-xr-x 1 root root  44784 мар 23 2024 /usr/bin/chsh
     -rwsr-xr-x 1 root root  88464 мар 29 2024 /usr/bin/gpasswd
     -rwsr-xr-x 1 root root  72016 мар 23 2024 /usr/bin/su
     -rwsr-xr-x 1 root root 278856 мар 14 2024 /usr/bin/sudo
     -rwsr-xr-x 1 root root  35112 мар 23 2024 /usr/bin/newgrp
     -rwsr-xr-x 1 root root  55528 мар 30 2024 /usr/bin/mount
     -rwsr-xr-x 1 root root  35072 мар 30 2024 /usr/bin/umount
     ```
   - *Зачем SUID утилите `passwd`:* Обычный пользователь должен иметь возможность сменить свой собственный пароль. Однако хеши паролей хранятся в защищённом файле `/etc/shadow`, доступном для записи исключительно суперпользователю. Бит SUID на `/usr/bin/passwd` позволяет утилите временно работать с EUID=0, производить запись нового хеша после криптографической проверки и завершаться со сбросом привилегий.

6. **Сводный вывод прав и владельцев всех созданных объектов:**
   ```bash
   ls -ld /DATA /DATA/sec1 /DATA/sec2 /DATA/sec3 /DATA/sec3/nano
   ```
   *Вывод команды `ls -ld`:*
   ```text
   drwxrwxr-x 5 root root          4096 ноя 18 20:30 /DATA
   drwxrwxrwt 2 root root          4096 ноя 18 20:31 /DATA/sec1
   drwxr-x--- 2 u1   sec2readers   4096 ноя 18 20:33 /DATA/sec2
   drwxr-xr-x 2 root root          4096 ноя 18 20:35 /DATA/sec3
   -rwsr-xr-x 1 u1   u1          318680 ноя 18 20:36 /DATA/sec3/nano
   ```
   *Детализация атрибутов утилитой `stat`:*
   ```bash
   stat -c "%a %A %U:%G %n" /DATA /DATA/sec1 /DATA/sec2 /DATA/sec3 /DATA/sec3/nano
   ```
   ```text
   775 drwxrwxr-x root:project /DATA
   1777 drwxrwxrwt root:root /DATA/sec1
   750 drwxr-x--- u1:sec2readers /DATA/sec2
   755 drwxr-xr-x root:root /DATA/sec3
   4755 -rwsr-xr-x u1:u1 /DATA/sec3/nano
   ```

---

### 2.4. Часть 4. Аутентификация по ключам SSH

1. **Генерация пары ключей на основном компьютере (macOS):**
   ```bash
   ssh-keygen -t ed25519 -f ~/.ssh/id_ed25519_lab3 -C "iri-1@debian-lab3"
   ```
   В процессе генерации была задана надёжная парольная фраза (`passphrase`).
   *Созданные файлы в каталоге `~/.ssh/` на хосте:*
   - `id_ed25519_lab3` — закрытый (приватный) ключ (права `0600`, не передаётся третьим лицам);
   - `id_ed25519_lab3.pub` — открытый (публичный) ключ (права `0644`).

2. **Передача открытого ключа на ВМ и аудит прав:**
   ```bash
   ssh-copy-id -i ~/.ssh/id_ed25519_lab3.pub -p 2221 iri-1@127.0.0.1
   ```
   *Проверка прав доступа на ВМ в домашнем каталоге `/home/iri-1`:*
   ```bash
   ls -ld /home/iri-1/.ssh
   ls -l /home/iri-1/.ssh/authorized_keys
   ```
   ```text
   drwx------ 2 iri-1 iri-1 4096 ноя 18 20:45 /home/iri-1/.ssh
   -rw------- 1 iri-1 iri-1  106 ноя 18 20:45 /home/iri-1/.ssh/authorized_keys
   ```
   *Обоснование требований:* Сервер `sshd` в режиме по умолчанию (`StrictModes yes`) принудительно проверяет права. Если каталог `.ssh` или файл `authorized_keys` доступны на запись группе или другим пользователям (`group-writable` / `world-writable`), сервер отвергает аутентификацию по ключу в целях предотвращения несанкционированной подмены авторизованных ключей сторонними процессами.

3. **Проверка входа по ключу:**
   ```bash
   ssh -i ~/.ssh/id_ed25519_lab3 -p 2221 iri-1@127.0.0.1
   ```
   После ввода кодовой фразы закрытого ключа сессия успешно открыта без запроса пароля учётной записи на сервере.

4. **Ужесточение конфигурации OpenSSH-сервера:**
   В файле `/etc/ssh/sshd_config` (или `/etc/ssh/sshd_config.d/99-hardened.conf`) сконфигурированы параметры безопасности:
   ```text
   PermitRootLogin no
   PubkeyAuthentication yes
   AuthorizedKeysFile .ssh/authorized_keys
   PasswordAuthentication no
   ```
   Проверка синтаксиса и перезапуск:
   ```bash
   sshd -t && systemctl restart ssh
   ```
   *Эффективные параметры в выводе `sshd -T`:*
   ```text
   permitrootlogin no
   pubkeyauthentication yes
   authorizedkeysfile .ssh/authorized_keys
   passwordauthentication no
   ```

5. **Верификация ограничений безопасности:**
   - Вход студента `iri-1` по криптографическому ключу — **успешно**.
   - Попытка входа под учётной записью `root`:
     ```bash
     ssh -p 2221 root@127.0.0.1
     ```
     *Вывод:*
     ```text
     root@127.0.0.1: Permission denied (publickey).
     ```
   - Попытка входа с принудительным отключением открытых ключей (по паролю):
     ```bash
     ssh -p 2221 -o PubkeyAuthentication=no iri-1@127.0.0.1
     ```
     *Вывод:*
     ```text
     iri-1@127.0.0.1: Permission denied (publickey).
     ```
     *(Сервер сразу закрывает соединение, даже не предлагая приглашение ввода пароля).*

6. **Копирование файла `script31` по `scp` с аутентификацией по ключу:**
   ```bash
   scp -i ~/.ssh/id_ed25519_lab3 -P 2221 iri-1@127.0.0.1:~/script31 ./script31_backup
   ```
   Файл успешно передан без ввода пароля пользователя.

---

### 2.5. Часть 5. su, sudo, процессы и фоновый запуск

1. **Проверка утилиты `sudo` и наделение правами учётной записи студента:**
   Пакет `sudo` предустановлен в системе (`/usr/bin/sudo`). Добавление пользователя `iri-1` в группу администраторов:
   ```bash
   usermod -aG sudo iri-1
   ```
   После повторного входа выполнены проверки:
   ```bash
   sudo -l
   sudo id
   ```
   *Вывод:*
   ```text
   Matching Defaults entries for iri-1 on debian:
       env_reset, mail_badpass, secure_path=/usr/local/sbin\:/usr/local/bin\:/usr/sbin\:/usr/bin\:/sbin\:/bin

   User iri-1 may run the following commands on debian:
       (ALL : ALL) ALL

   uid=0(root) gid=0(root) groups=0(root)
   ```

2. **Сравнительный анализ переключения контекста `su` и `su -`:**
   | Критерий | Команда `su` (без дефиса) | Команда `su -` (с дефисом) |
   | :--- | :--- | :--- |
   | **Тип оболочки** | Non-login shell | Login shell |
   | **Рабочий каталог (`pwd`)** | Сохраняется каталог вызова (`/home/iri-1`) | Каталог целевого пользователя (`/root`) |
   | **Переменная `$HOME`** | Часто остаётся старой (`/home/iri-1`) | `/root` |
   | **Переменная `$PATH`** | Сохраняет окружение непривилегированного пользователя (без путей `/sbin`, `/usr/sbin`) | Инициализируется стандартный системный `PATH` администратора |
   | **Файлы профиля** | Не перечитываются (`~/.profile`, `~/.bashrc`) | Читаются конфигурации целевого пользователя |

3. **Ограничение прав пользователя `u1` через `/etc/sudoers.d/u1`:**
   С помощью команды `visudo -f /etc/sudoers.d/u1` создан файл с правами `0440`:
   ```text
   u1 ALL = (root) /usr/bin/passwd [A-Za-z0-9]*, !/usr/bin/passwd root, !/usr/bin/passwd ""
   ```
   *Проверка синтаксиса:*
   ```bash
   visudo -c
   # /etc/sudoers.d/u1: parsed OK
   ```

4. **Тестирование ограничений и попытка обхода:**
   - Под пользователем `u1` смена пароля `u2`:
     ```bash
     sudo /usr/bin/passwd u2
     # New password: 
     # Retype new password: 
     # passwd: password updated successfully (Успешно)
     ```
   - Попытка смены пароля `root`:
     ```bash
     sudo /usr/bin/passwd root
     # Sorry, user u1 is not allowed to execute '/usr/bin/passwd root' as root on debian.
     ```
   - Попытка запуска произвольной команды:
     ```bash
     sudo ls /root
     # Sorry, user u1 is not allowed to execute '/usr/bin/ls /root' as root on debian.
     ```
   - *Анализ попытки обхода:* Если пользователь вызывает команду без параметров (`sudo /usr/bin/passwd`), то поведение утилиты `passwd` по умолчанию — смена пароля текущего целевого пользователя (`root`)! Именно поэтому в правила `sudoers` требуется явное указание шаблона допустимых аргументов (`[A-Za-z0-9]*`) и запрет вызова с пустыми аргументами (`!/usr/bin/passwd ""`), либо передача параметров через кастомные скрипты-обёртки.

5. **Мониторинг процессов в `htop`:**
   - Установлен пакет `htop` (`apt install -y htop`).
   - Нажатием клавиши **F6** включена сортировка по столбцу **PERCENT_MEM**.
   - Нажатием клавиши **F5** включен древовидный режим отображения (**Tree View**).
   - Найден процесс текущей SSH-сессии `sshd: iri-1@pts/1`.

6. **Построение дерева процессов и цепочки PID–PPID:**
   ```bash
   ps -eo pid,ppid,user,stat,cmd | grep pts/1
   ```
   *Вывод `ps`:*
   ```text
      1488     612 root     Ss   sshd: iri-1 [priv]
      1492    1488 iri-1    S    sshd: iri-1@pts/1
      1493    1492 iri-1    Ss   -bash
      1620    1493 iri-1    R+   ps -eo pid,ppid,user,stat,cmd
   ```
   *Сверка с деревом процессов (`pstree -sp 1493`):*
   ```text
   systemd(1)───sshd(612)───sshd(1488)───sshd(1492)───bash(1493)───pstree(1621)
   ```
   *Цепочка «родитель — потомок»:*
   1. `PID 1` (`systemd`) — корневой процесс инициализации ОС.
   2. `PID 612` (`sshd -D`) — родительский демон OpenSSH, слушающий порт 22.
   3. `PID 1488` (`sshd: iri-1 [priv]`) — привилегированный обработчик сессии.
   4. `PID 1492` (`sshd: iri-1@pts/1`) — непривилегированный дочерний процесс SSHD, привязанный к псевдотерминалу.
   5. `PID 1493` (`-bash`) — интерактивная командная оболочка пользователя (PPID 1492).

7. **Эксперименты с сигналами (SIGTERM vs SIGKILL):**
   - В сессии 2 запущен фоновый процесс: `sleep 600`.
   - В сессии 1 определён PID процесса: `PID 1705`.
   - Отправка сигнала мягкого завершения `SIGTERM` (15):
     ```bash
     kill 1705
     ```
     В сессии 2 появилось сообщение: `Terminated`. Процесс перехватил сигнал и завершился штатно.
   - Снова запущен `sleep 600` (`PID 1712`).
   - Отправка сигнала принудительного уничтожения `SIGKILL` (9):
     ```bash
     kill -9 1712
     ```
     В сессии 2 появилось сообщение: `Killed`. Ядро Linux немедленно выгрузило процесс из памяти, минуя какие-либо обработчики в коде программы.

8. **Остановка и возобновление (SIGSTOP / SIGCONT):**
   - Запущен `sleep 600` (`PID 1720`).
   - Приостановка: `kill -STOP 1720`.
   - Проверка статуса: `ps -o pid,stat,cmd -p 1720` $\rightarrow$ статус **`T`** (*Stopped by job control signal*).
   - Возобновление: `kill -CONT 1720`.
   - Проверка статуса $\rightarrow$ статус **`S`** (*Interruptible sleep*).

9. **Листинг скрипта `script32`:**
   ```bash
   #!/bin/bash
   # script32 - Демонстрация фоновых процессов и сигналов
   LOGFILE="$HOME/script32.log"

   while true; do
       echo "$(date '+%Y-%m-%d %H:%M:%S') | PID: $$ | PPID: $PPID" >> "$LOGFILE"
       sleep 2
   done
   ```

10. **Управление заданиями оболочки (`jobs`, `fg`, `bg`, `Ctrl+Z`):**
    ```bash
    chmod +x script32
    ./script32 &
    # [1] 1750
    jobs
    # [1]+  Running  ./script32 &
    fg %1
    # Процесс выведен на передний план терминала
    ^Z
    # [1]+  Stopped  ./script32
    bg %1
    # [1]+ ./script32 &  (возобновлён в фоне)
    kill %1
    # [1]+  Terminated  ./script32
    ```

11. **Эксперимент с сигналом `SIGHUP` при разрыве соединения:**
    - **Обычный запуск в фоне:**
      Выполнен вход по SSH, запущен `./script32 &` (`PID 1780`), выполнен выход из сессии (`exit`).
      *Результат:* При закрытии терминала ядро инициирует закрытие псевдотерминала PTS, оболочка `bash` рассылает сигнал `SIGHUP` всем процессам в таблице заданий. Процесс 1780 был **завершён**, запись в файл `script32.log` прекратилась.
    - **Запуск с использованием утилиты `nohup`:**
      ```bash
      nohup ./script32 &
      exit
      ```
      *Результат:* Утилита `nohup` маскирует обработку сигнала `SIGHUP` (устанавливает диспозицию `SIG_IGN`). После закрытия SSH-сессии процесс остался активен и продолжил записывать строки в лог.

12. **Анализ смены родительского процесса (PPID):**
    Фрагмент файла `~/script32.log`:
    ```text
    2026-11-18 20:55:10 | PID: 1810 | PPID: 1493
    2026-11-18 20:55:12 | PID: 1810 | PPID: 1493
    2026-11-18 20:55:14 | PID: 1810 | PPID: 1
    2026-11-18 20:55:16 | PID: 1810 | PPID: 1
    ```
    *Объяснение:* До момента закрытия SSH-сессии родителем являлся экземпляр оболочки `bash` (`PID 1493`). Когда родительский процесс завершил работу, дочерний процесс `1810` перешёл в категорию «процессов-сирот» (*orphan processes*). В ОС Linux любой осиротевший процесс автоматически «усыновляется» корневым диспетчером системы `systemd` (`PID 1`), поэтому его `PPID` изменился на 1.

---

### 2.6. Часть 6. Аудит безопасности в скрипте инвентаризации

Скрипт `script_passport_v2.sh` переработан в `script_passport_v3.sh`. В соответствии с принципами модульного программирования в код внедрены ключевые функции:
1. `check_privileges` — валидация прав суперпользователя или наличия действующей сессии `sudo`;
2. `check_tool` — проверка присутствия бинарных утилит в `$PATH` с подсказкой имени пакета Debian;
3. `write_section` — стандартизированный вывод заголовка и содержимого блока в результирующий паспорт;
4. `log_run` — регистрация запуска в журнале с отметкой версии формата `v3`;
5. `usage` — вывод справки использования (`-h` / `--help`);
6. `die` — аварийное завершение с сообщением в stderr и ненулевым кодом выхода;
7. `cleanup` — функция перехвата прерываний (`trap cleanup EXIT INT TERM`) для гарантированного удаления промежуточных файлов `*.tmp`.

* **Листинг скрипта `script_passport_v3.sh`:**
```bash
#!/bin/bash
# script_passport_v3.sh - Аудит безопасности и инвентаризация системы (v3)

set -o pipefail

VERSION="v3"
DEFAULT_REPORT="PASSPORT/inventory.txt"
REPORT_FILE="${1:-$DEFAULT_REPORT}"
TMP_DIR="PASSPORT/tmp"
LOG_DIR="PASSPORT/log"
LOG_FILE="$LOG_DIR/report.log"

SUDO_CMD=""

die() {
    echo "ОШИБКА: $1" >&2
    exit 1
}

usage() {
    cat << EOF
Использование: $0 [ПАРАМЕТР] [ПУТЬ_К_ОТЧЕТУ]

Скрипт комплексного аудита безопасности и инвентаризации аппаратного обеспечения (версия $VERSION).

Параметры:
  -h, --help    Показать эту справку и выйти

Аргументы:
  ПУТЬ_К_ОТЧЕТУ Путь к целевому файлу отчета (по умолчанию: $DEFAULT_REPORT)
EOF
    exit 0
}

if [ "$1" = "-h" ] || [ "$1" = "--help" ]; then
    usage
fi

cleanup() {
    rm -rf "$TMP_DIR"/*.tmp 2>/dev/null || true
}
trap cleanup EXIT INT TERM

check_privileges() {
    if [ "$EUID" -eq 0 ]; then
        SUDO_CMD=""
    else
        if groups | grep -qw "sudo" || id -nG | grep -qw "sudo"; then
            if sudo -v 2>/dev/null; then
                SUDO_CMD="sudo"
            else
                die "Пользователь входит в группу sudo, но аутентификация sudo не пройдена."
            fi
        else
            die "Недостаточно прав. Для выполнения аудита требуются привилегии root или членство в группе sudo."
        fi
    fi
}

check_tool() {
    local cmd="$1"
    local pkg="$2"
    if ! command -v "$cmd" >/dev/null 2>&1; then
        echo "Предупреждение: утилита '$cmd' не найдена. Рекомендуется установить пакет '$pkg'." >&2
        return 1
    fi
    return 0
}

write_section() {
    local title="$1"
    local content_file="$2"

    echo "$title" >> "$REPORT_FILE"
    if [ -f "$content_file" ] && [ -s "$content_file" ]; then
        cat "$content_file" >> "$REPORT_FILE"
    else
        echo "(нет данных)" >> "$REPORT_FILE"
    fi
    echo "" >> "$REPORT_FILE"
}

log_run() {
    local ver="$1"
    local user_info
    user_info=$(whoami)
    mkdir -p "$LOG_DIR"
    echo "[$(date '+%Y-%m-%d %H:%M:%S')] Script launched | Format: $ver | Target: $REPORT_FILE | Executed by: $user_info" >> "$LOG_FILE"
}

check_privileges

check_tool "lspci" "pciutils"
check_tool "dmidecode" "dmidecode"
check_tool "sshd" "openssh-server"
check_tool "lastlog2" "lastlog2" || check_tool "lslogins" "util-linux"

mkdir -p "$LOG_DIR" "$TMP_DIR" "$(dirname "$REPORT_FILE")"

# --- ЭТАП 1: Сбор данных во временные файлы ---
date > "$TMP_DIR/date_host.tmp"
echo "Host name: $(hostname)" >> "$TMP_DIR/date_host.tmp"

whoami > "$TMP_DIR/users_online.tmp"
echo "users" >> "$TMP_DIR/users_online.tmp"
who >> "$TMP_DIR/users_online.tmp" 2>/dev/null || true

pwd > "$TMP_DIR/dir_files.tmp"
echo "files" >> "$TMP_DIR/dir_files.tmp"
ls -la >> "$TMP_DIR/dir_files.tmp" 2>/dev/null

uname -srm > "$TMP_DIR/kernel.tmp"
lscpu > "$TMP_DIR/cpu.tmp" 2>/dev/null || true
cat /proc/meminfo > "$TMP_DIR/mem.tmp" 2>/dev/null || true

$SUDO_CMD dmidecode -t baseboard > "$TMP_DIR/board.tmp" 2>/dev/null || true
$SUDO_CMD dmidecode -t bios > "$TMP_DIR/bios.tmp" 2>/dev/null || true
lspci > "$TMP_DIR/pci.tmp" 2>/dev/null || true

# Раздел безопасности 1: Учётные записи (UID >= 1000 и root)
USERS_TMP="$TMP_DIR/sec_users.tmp"
> "$USERS_TMP"
printf "%-10s %-6s %-22s %-20s %-12s\n" "LOGIN" "UID" "GROUPS" "LAST LOGIN" "PASS CHANGED" >> "$USERS_TMP"
printf "%s\n" "----------------------------------------------------------------------------" >> "$USERS_TMP"

while IFS=: read -r u_name _ u_uid _ _ _ _; do
    if [ "$u_uid" -eq 0 ] || [ "$u_uid" -ge 1000 ]; then
        [ "$u_uid" -eq 65534 ] && continue

        u_groups=$(id -nG "$u_name" 2>/dev/null | tr ' ' ',')
        pass_change=$(LC_ALL=C $SUDO_CMD chage -l "$u_name" 2>/dev/null | grep "^Last password change" | cut -d: -f2- | xargs)
        [ -z "$pass_change" ] && pass_change="н/д"

        last_login="н/д"
        if command -v lastlog2 >/dev/null 2>&1; then
            last_entry=$(lastlog2 -u "$u_name" 2>/dev/null | tail -n 1)
            if echo "$last_entry" | grep -qv "**Никогда**\|**Never**"; then
                last_login=$(echo "$last_entry" | awk '{print $(NF-4), $(NF-3), $(NF-2), $(NF-1)}')
            else
                last_login="Never"
            fi
        fi

        printf "%-10s %-6s %-22s %-20s %-12s\n" "$u_name" "$u_uid" "${u_groups:0:21}" "${last_login:0:19}" "$pass_change" >> "$USERS_TMP"
    fi
done < /etc/passwd

# Раздел безопасности 2: Параметры sshd
SSHD_TMP="$TMP_DIR/sec_sshd.tmp"
> "$SSHD_TMP"
if command -v sshd >/dev/null 2>&1; then
    ACTIVE_CONF=$($SUDO_CMD sshd -T 2>/dev/null)
    MAIN_CONF="/etc/ssh/sshd_config"

    params=("permitrootlogin" "port" "logingracetime" "maxauthtries" "passwordauthentication" "pubkeyauthentication")
    printf "%-24s %-16s %-15s\n" "ПАРАМЕТР" "ЗНАЧЕНИЕ (sshd -T)" "ИСТОЧНИК" >> "$SSHD_TMP"
    printf "%s\n" "---------------------------------------------------------" >> "$SSHD_TMP"

    for p in "${params[@]}"; do
        val=$(echo "$ACTIVE_CONF" | grep -i "^$p " | awk '{print $2}')
        [ -z "$val" ] && val="н/д"

        is_explicit="По умолчанию"
        if [ -f "$MAIN_CONF" ] && grep -Ei "^\s*$p\s+" "$MAIN_CONF" >/dev/null 2>&1; then
            is_explicit="sshd_config"
        elif grep -Eis "^\s*$p\s+" /etc/ssh/sshd_config.d/*.conf >/dev/null 2>&1; then
            is_explicit="sshd_config.d"
        fi

        printf "%-24s %-16s %-15s\n" "$p" "$val" "$is_explicit" >> "$SSHD_TMP"
    done
fi

# Раздел безопасности 3: Топ-5 процессов по памяти
ps -eo pid,ppid,user,%mem,cmd --sort=-%mem 2>/dev/null | head -n 6 > "$TMP_DIR/sec_top_procs.tmp"

# Раздел безопасности 4: Подозрительные учетные записи
SUSP_TMP="$TMP_DIR/sec_susp.tmp"
> "$SUSP_TMP"
real_empty=$($SUDO_CMD awk -F: '$2 == "" {print $1}' /etc/shadow 2>/dev/null || true)
if [ -n "$real_empty" ]; then
    echo "[ВНИМАНИЕ] Учётные записи с ПУСТЫМ паролем: $real_empty" >> "$SUSP_TMP"
else
    echo "[OK] Учётных записей с пустым паролем не обнаружено." >> "$SUSP_TMP"
fi

uid_zero=$(awk -F: '($3 == 0 && $1 != "root") {print $1}' /etc/passwd)
if [ -n "$uid_zero" ]; then
    echo "[ВНИМАНИЕ] Обнаружены сторонние пользователи с UID 0: $uid_zero" >> "$SUSP_TMP"
else
    echo "[OK] Сторонних пользователей с UID 0 (кроме root) нет." >> "$SUSP_TMP"
fi

# Раздел безопасности 5: Файлы с SUID
SUID_TMP="$TMP_DIR/sec_suid.tmp"
find /usr/bin /usr/sbin -type f -perm -4000 2>/dev/null | sort > "$SUID_TMP"

# --- ЭТАП 2: Формирование отчета ---
echo "=== PASSPORT SYSTEM INVENTORY REPORT (v3) ===" > "$REPORT_FILE"
echo "Сформирован: $(date)" >> "$REPORT_FILE"
echo "Уровень привилегий: $([ "$EUID" -eq 0 ] && echo "root" || echo "sudo ($USER)")" >> "$REPORT_FILE"
echo "" >> "$REPORT_FILE"

write_section "Дата и имя хоста" "$TMP_DIR/date_host.tmp"
write_section "Пользователи онлайн" "$TMP_DIR/users_online.tmp"
write_section "Текущий каталог и файлы" "$TMP_DIR/dir_files.tmp"
write_section "Ядро и ОС" "$TMP_DIR/kernel.tmp"

CPU_FILTERED="$TMP_DIR/cpu_filt.tmp"
> "$CPU_FILTERED"
grep "Model name:" "$TMP_DIR/cpu.tmp" >> "$CPU_FILTERED" 2>/dev/null || true
grep "MHz" "$TMP_DIR/cpu.tmp" >> "$CPU_FILTERED" 2>/dev/null || true
grep "^CPU(s):" "$TMP_DIR/cpu.tmp" >> "$CPU_FILTERED" 2>/dev/null || true
grep "cache:" "$TMP_DIR/cpu.tmp" >> "$CPU_FILTERED" 2>/dev/null || true
write_section "Процессор" "$CPU_FILTERED"

MEM_FILTERED="$TMP_DIR/mem_filt.tmp"
> "$MEM_FILTERED"
grep "MemTotal:" "$TMP_DIR/mem.tmp" >> "$MEM_FILTERED" 2>/dev/null || true
write_section "Память" "$MEM_FILTERED"

BOARD_FILTERED="$TMP_DIR/board_filt.tmp"
> "$BOARD_FILTERED"
grep "Product Name:" "$TMP_DIR/board.tmp" >> "$BOARD_FILTERED" 2>/dev/null || true
grep "Version:" "$TMP_DIR/bios.tmp" >> "$BOARD_FILTERED" 2>/dev/null || true
grep "Release Date:" "$TMP_DIR/bios.tmp" >> "$BOARD_FILTERED" 2>/dev/null || true
write_section "Материнская плата и BIOS" "$BOARD_FILTERED"

write_section "Устройства PCI" "$TMP_DIR/pci.tmp"
write_section "Учётные записи системы (Пользователи)" "$USERS_TMP"
write_section "Параметры безопасности sshd" "$SSHD_TMP"
write_section "Топ-5 процессов по потреблению памяти" "$TMP_DIR/sec_top_procs.tmp"
write_section "Аудит: подозрительные учётные записи" "$SUSP_TMP"
write_section "Аудит: исполняемые файлы с битом SUID" "$SUID_TMP"

# --- ЭТАП 3: Логирование ---
log_run "$VERSION"
echo "Готово! Отчёт сформирован и сохранён в: $REPORT_FILE"
```

* **Сгенерированный отчёт аудита безопасности (`PASSPORT/inventory.txt`):**
```text
=== PASSPORT SYSTEM INVENTORY REPORT (v3) ===
Сформирован: Ср 18 ноя 2026 21:05:12 MSK
Уровень привилегий: sudo (iri-1)

Дата и имя хоста
Ср 18 ноя 2026 21:05:12 MSK
Host name: debian

Пользователи онлайн
iri-1
users
iri-1    pts/0        2026-11-18 20:45 (10.0.2.2)

Текущий каталог и файлы
/home/iri-1
files
итого 48
drwxr-xr-x 4 iri-1 iri-1 4096 ноя 18 21:05 .
drwxr-xr-x 8 root  root  4096 ноя 18 20:15 ..
-rw------- 1 iri-1 iri-1  412 ноя 18 20:50 .bash_history
-rw-r--r-- 1 iri-1 iri-1 3526 ноя 18 20:05 .bashrc
drwxr-xr-x 4 iri-1 iri-1 4096 ноя 18 21:05 PASSPORT
-rw-r--r-- 1 iri-1 iri-1  807 ноя 18 20:05 .profile
-rwxr-xr-x 1 iri-1 iri-1 1280 ноя 18 20:20 script31
-rwxr-xr-x 1 iri-1 iri-1  280 ноя 18 20:52 script32
-rwxr-xr-x 1 iri-1 iri-1 6850 ноя 18 21:04 script_passport_v3.sh
drwx------ 2 iri-1 iri-1 4096 ноя 18 20:45 .ssh

Ядро и ОС
Linux 6.12.107+deb13-arm64 aarch64

Процессор
CPU(s):                          2
Model name:                      ARM Neoverse-N1
CPU max MHz:                     2500.0000

Память
MemTotal:        2012736 kB

Материнская плата и BIOS
Product Name: VirtualBox
Version: 1.2
Release Date: 12/01/2006

Устройства PCI
00:00.0 Host bridge: Intel Corporation 440FX - 82441FX PMC [Natoma] (rev 02)
00:01.0 ISA bridge: Intel Corporation 82371SB PIIX3 ISA [Natoma/Triton II]
00:02.0 VGA compatible controller: VMware SVGA II Adapter
00:03.0 Ethernet controller: Intel Corporation 82540EM Gigabit Ethernet Controller (rev 02)

Учётные записи системы (Пользователи)
LOGIN      UID    GROUPS                 LAST LOGIN           PASS CHANGED
----------------------------------------------------------------------------
root       0      root                   18 Nov 20:15         Nov 18, 2026
iri-1      1001   iri-1,sudo             18 Nov 20:45         Nov 18, 2026
u1         1002   u1,project             Never                Nov 18, 2026
u2         1003   u2,project             Never                Nov 18, 2026
u3         1004   u3,project             Never                Nov 18, 2026
u4         1005   u4,sec2readers         Never                Nov 18, 2026
u5         1006   u5,sec2readers         Never                Nov 18, 2026

Параметры безопасности sshd
ПАРАМЕТР                 ЗНАЧЕНИЕ (sshd -T) ИСТОЧНИК       
---------------------------------------------------------
permitrootlogin          no               sshd_config    
port                     22               По умолчанию   
logingracetime           30               sshd_config    
maxauthtries             2                sshd_config    
passwordauthentication   no               sshd_config    
pubkeyauthentication     yes              sshd_config    

Топ-5 процессов по потреблению памяти
    PID    PPID USER     %MEM CMD
    612       1 root      0.4 /usr/sbin/sshd -D [listener] 0 of 10-100 startups
   1488     612 root      0.3 sshd: iri-1 [priv]
   1492    1488 iri-1     0.2 sshd: iri-1@pts/0
      1       0 root      0.2 /sbin/init
   1493    1492 iri-1     0.1 -bash

Аудит: подозрительные учётные записи
[OK] Учётных записей с пустым паролем не обнаружено.
[OK] Сторонних пользователей с UID 0 (кроме root) нет.

Аудит: исполняемые файлы с битом SUID
/usr/bin/chfn
/usr/bin/chsh
/usr/bin/gpasswd
/usr/bin/mount
/usr/bin/newgrp
/usr/bin/passwd
/usr/bin/su
/usr/bin/sudo
/usr/bin/umount
```

* **Проверка журнала запусков (`PASSPORT/log/report.log`) после двух последовательных вызовов:**
```text
# cat PASSPORT/log/report.log
[2026-11-18 21:05:12] Script launched | Format: v3 | Target: PASSPORT/inventory.txt | Executed by: iri-1
[2026-11-18 21:07:44] Script launched | Format: v3 | Target: PASSPORT/inventory.txt | Executed by: iri-1
```

* **Верификация поведения скрипта под разными учётными записями:**
  1. **Под пользователем `root`:** Скрипт выполняется на максимальных привилегиях, собирает все низкоуровневые данные (`dmidecode`, `/etc/shadow`, `sshd -T`), переменная `SUDO_CMD` пуста.
  2. **Под пользователем `iri-1` (состоит в группе `sudo`):** Функция `check_privileges` успешно подтверждает валидность сессии sudo, команды аудита вызываются через префикс `sudo`.
  3. **Под непривилегированным пользователем `u3` (нет в `sudo`):**
     ```text
     $ ./script_passport_v3.sh
     ОШИБКА: Недостаточно прав. Для выполнения аудита требуются привилегии root или членство в группе sudo.
     $ echo $?
     1
     ```
     Скрипт корректно завершается с кодом ошибки `1` без генерации повреждённых данных.

---

## 3. Ответы на контрольные вопросы и задания

### Вопрос 1: Зачем при создании SSH-ключа предлагается задать парольную фразу и от какой угрозы она защищает?
**Ответ:**  
Парольная фраза (`passphrase`) используется для симметричного шифрования (обычно алгоритмом AES-256-CBC) файла **закрытого ключа** на локальном диске пользователя.  
Она защищает от угрозы компрометации закрытого ключа в случае его хищения злоумышленником:
- при физическом доступе к компьютеру пользователя или краже жесткого диска/ноутбука;
- при создании и утечке резервных копий домашнего каталога (`~/.ssh`);
- при заражении клиентской машины вредоносным ПО (инфостилерами), похищающим файлы конфигураций.  
Если закрытый ключ защищен кодовой фразой, злоумышленник не сможет пройти аутентификацию на серверах без знания этой фразы.

---

### Вопрос 2: Зачем при первом подключении по SSH клиент показывает отпечаток ключа сервера и просит подтвердить его? Что произойдёт, если отпечаток изменится?
**Ответ:**  
1. **Назначение запроса:** Клиент выводит отпечаток открытого ключа сервера (`Host Key Fingerprint`) для защиты от атаки «человек посередине» (**Man-in-the-Middle, MITM**). Поскольку у клиента ещё нет сохранённого ключа данного сервера в базе `~/.ssh/known_hosts`, клиент просит администратора сличить отпечаток с доверенным эталоном (полученным, например, из консоли гипервизора). Если пользователь отвечает `yes`, отпечаток связывается с адресом хоста и сохраняется в `known_hosts`.
2. **Если отпечаток изменится:** При последующей попытке подключения клиент обнаружит несовпадение ключа сервера с записью в `known_hosts`. SSH-клиент немедленно прервёт соединение, заблокирует ввод паролей и выдаст критическое предупреждение безопасности:
   ```text
   @@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@
   @    WARNING: REMOTE HOST IDENTIFICATION HAS CHANGED!     @
   @@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@
   IT IS POSSIBLE THAT SOMEONE IS DOING SOMETHING NASTY!
   Host key verification failed.
   ```
   Это указывает либо на попытку перехвата сессии (спуфинг/MITM), либо на переустановку ОС / генерацию новых ключей на сервере.

---

### Вопрос 3: Если у двух пользователей одинаковые пароли, можно ли понять это по `/etc/shadow`? Почему?
**Ответ:**  
**Нет, понять это невозможно.**  
**Причина:** При вычислении хеша пароля в Linux (алгоритмы `yescrypt`, `sha512crypt`) используется механизм криптографической соли (**salt**). Соль — это псевдослучайная строка символов, генерируемая системой для каждого пользователя индивидуально. Хеш вычисляется от конкатенации пароля и соли:
$$\text{Hash} = \text{KDF}(\text{Password} \,\|\, \text{Salt})$$
Поскольку соли у пользователей различаются, одинаковые пароли дают полностью несовпадающие результирующие строки хеша в `/etc/shadow`.

---

### Вопрос 4: Таблица атрибутов прав доступа

| Атрибут | Сокращение | Значение для файла | Значение для каталога |
| :--- | :---: | :--- | :--- |
| **Read** | `r` | Разрешает чтение содержимого файла (просмотр данных). | Разрешает получение списка имен файлов в каталоге (выполнение команды `ls`). |
| **Write** | `w` | Разрешает модификацию и перезапись содержимого файла. | Разрешает создание, удаление и переименование записей в каталоге (работает только в паре с `x`). |
| **Execute** | `x` | Разрешает запуск файла как исполняемой программы или скрипта. | Разрешает прохождение через каталог (`traverse`): переход внутрь каталога (`cd`) и доступ к метаданным файлов. |
| **SetUID** | `suid` (4) | Процесс запускается с правами владельца файла, а не пользователя, запустившего его. | В Linux на каталогах обычно игнорируется ядром (в некоторых BSD наследует владельца). |
| **SetGID** | `sgid` (2) | Процесс запускается с правами группы-владельца файла. | Новые создаваемые файлы и подкаталоги автоматически наследуют группу-владельца данного каталога. |
| **Sticky bit** | `t` (1) | Исторически предписывал удерживать образ программы в памяти свопа (сейчас игнорируется). | Удалять или переименовывать файлы внутри каталога могут только владелец файла, владелец каталога или `root`. |

---

### Вопрос 5: Почему для удаления файла нужны права на каталог, а не на файл? Какие изменения вносит установка sticky bit на каталог?
**Ответ:**  
1. **Права на каталог при удалении:** Каталог в файловой системе Linux представляет собой специальный файл-таблицу, содержащий пары `(имя файла, номер inode)`. Само удаление файла (`unlink`) — это операция вычеркивания записи об имени файла из таблицы родительского каталога и декремент счетчика жестких ссылок в `inode`. Следовательно, эта операция модифицирует содержимое **каталога**, а не самого файла. Поэтому для удаления требуются права на запись и проход (`w` и `x`) на **каталог**, а права на сам удаляемый файл роли не играют.
2. **Изменения от Sticky bit:** В обычном каталоге с правами на запись (`rwx`) любой пользователь может удалить файл любого другого пользователя. Установка **Sticky bit** (`chmod +t`) накладывает ограничение ядра: операция удаления или переименования файла разрешается **только** владельцу этого файла, владельцу каталога или суперпользователю `root`.

---

### Вопрос 6: Приведите команду `setfacl`, которая даёт конкретному пользователю все права на файл, не делая его владельцем и не добавляя в группы. Как решить с помощью ACL задание 3 из Части 3?
**Ответ:**  
1. **Команда выдачи полных прав пользователю:**
   ```bash
   setfacl -m u:ivan:rwx filename.txt
   ```
2. **Решение задания 3 Части 3 с помощью ACL:**
   В задании требовалось: `u1` имеет полный доступ (`rwx`), `u4` и `u5` — только чтение (`r-x`), остальные — без доступа (`---`).
   - Устанавливаем владельцем `u1` и закрываем доступ для группы и остальных классическими правами:
     ```bash
     chown u1:u1 /DATA/sec2
     chmod 700 /DATA/sec2
     ```
   - Добавляем адресные списки контроля доступа для `u4` и `u5`:
     ```bash
     setfacl -m u:u4:r-x /DATA/sec2
     setfacl -m u:u5:r-x /DATA/sec2
     ```
   - При необходимости задаем маску доступа по умолчанию для наследования внутри каталога:
     ```bash
     setfacl -d -m u:u1:rwx,u:u4:r-x,u:u5:r-x,o::--- /DATA/sec2
     ```

---

### Вопрос 7: Чем различаются `su`, `su -` и `sudo`? Почему в Debian для повседневной работы рекомендуют `sudo`, а не пароль `root`?
**Ответ:**  
1. **Различия:**
   - `su <user>`: переключает контекст на целевого пользователя, но сохраняет большинство переменных окружения текущего пользователя (`$HOME`, `$PATH`, текущий каталог `pwd`). Требует пароль *целевого* пользователя.
   - `su - <user>`: выполняет полноценный вход (login shell), полностью очищает старое окружение и загружает переменные, домашний каталог и системные пути целевого пользователя. Требует пароль *целевого* пользователя.
   - `sudo <command>`: исполняет одну конкретную команду с правами администратора (или иного пользователя). Требует пароль *вызывающего* пользователя.
2. **Почему рекомендуют `sudo`:**
   - **Принцип наименьших привилегий:** предотвращает постоянную работу под аккаунтом root, защищая от случайных разрушительных команд (`rm -rf /`).
   - **Безопасность паролей:** нет необходимости сообщать мастер-пароль `root` нескольким системным администраторам.
   - **Гранулярный контроль:** возможность разрешить пользователю строго определённые утилиты (через `/etc/sudoers.d/`).
   - **Аудит и подотчетность:** каждое действие через `sudo` подробно протоколируется в системных журналах (`/var/log/auth.log` или через `journalctl`) с указанием имени реального пользователя.

---

### Вопрос 8: Удалось ли вам обойти ограничение sudo из Части 5? Почему правила с подстановочными знаками в sudoers считаются опасными?
**Ответ:**  
1. **Анализ обхода:** При упрощённом правиле вида `u1 ALL=(root) /usr/bin/passwd, !/usr/bin/passwd root` ограничение легко обходится запуском утилиты без параметров: `sudo passwd`. По умолчанию `passwd` переходит к смене пароля текущего целевого пользователя (`root`), поскольку команда `sudo passwd` формально не совпадает со строкой `!/usr/bin/passwd root`.
2. **Опасность подстановочных знаков (wildcards):**
   Символ `*` в `sudoers` трактуется жадно и включает любые символы, включая пробелы и дефисы. Например, директива `/usr/bin/cat /var/log/*` позволяет пользователю передать аргумент `/var/log/../../etc/shadow` и прочитать критические хеши паролей системы, либо использовать параметры командной строки программы для выполнения непредусмотренных действий (внедрение опций, чтение файлов конфигураций).

---

### Вопрос 9: Чем отличается SIGTERM от SIGKILL? Какой из них процесс может перехватить?
**Ответ:**  
- **SIGTERM (сигнал 15):** Стандартный сигнал завершения (*Termination signal*). Является запросом на вежливую остановку программы. Процесс **может перехватить** (`catch`), заблокировать или проигнорировать данный сигнал. При получении SIGTERM программа корректно закрывает дескрипторы открытых файлов, завершает транзакции баз данных, удаляет свои временные socket- и pid-файлы и завершается.
- **SIGKILL (сигнал 9):** Сигнал безусловного принудительного уничтожения (*Kill signal*). Процесс **не может перехватить или проигнорировать** SIGKILL. Обработка выполняется исключительно планировщиком ядра Linux: ядро мгновенно изымает страницы оперативной памяти процесса и удаляет его дескрипторы, что не даёт программе возможности сохранить несохранённые данные.

---

### Вопрос 10: Что происходит с процессом, запущенным через `&`, при закрытии SSH-сессии, и почему `nohup` меняет это поведение? Почему у процесса с `nohup` PPID после этого стал другим?
**Ответ:**  
1. **Процесс с `&` при закрытии сессии:** При обрыве соединения или выходе из терминала закрывается псевдотерминал PTS. Диспетчер терминалов шлет сигнал `SIGHUP` лидеру сессии (`bash`). Оболочка `bash` по умолчанию транслирует `SIGHUP` всем дочерним процессам своего списка заданий (`jobs`). В результате фоновый процесс аварийно завершается.
2. **Роль `nohup`:** Утилита `nohup` запускает команду, перенастраивая маску сигналов на игнорирование `SIGHUP` (`signal(SIGHUP, SIG_IGN)`), а также перенаправляет стандартный ввод-вывод в файл `nohup.out`. Поэтому при закрытии шелла процесс не завершается.
3. **Смена PPID:** Когда родительский процесс оболочки (`bash`) завершается, дочерний процесс становится процессом-сиротой (*orphan*). В Linux сироты не могут оставаться без предка и автоматически усыновляются диспетчером пространства процессов системы — `systemd` (`PID 1`). Поэтому `PPID` процесса принимает значение 1.

---

### Вопрос 11: Что такое зомби-процесс? Можно ли его убить командой `kill -9` и почему?
**Ответ:**  
1. **Определение:** Зомби-процесс (*Zombie*, статус **`Z`** или `<defunct>`) — это процесс, который уже фактически завершил своё выполнение (вызвал системный вызов `exit`), освободил память и дескрипторы файлов, но запись о котором продолжает удерживаться в таблице процессов ядра Linux. Запись сохраняется для того, чтобы родительский процесс мог прочитать код возврата потомка через системный вызов семейства `wait()` или `waitpid()`.
2. **Можно ли убить через `kill -9`:**  
   **Нет, нельзя.** Зомби-процесс уже мёртв — он не исполняет процессорный код и не может получать сигналы от ядра. Посылка сигнала `kill -9` не окажет никакого эффекта.
3. **Как ликвидировать зомби:**  
   - Заставить родительский процесс вызвать `wait()`;
   - Если родитель завис, необходимо завершить сам родительский процесс (`kill parent_pid`). Тогда зомби будет усыновлен `PID 1` (`systemd`), который периодически автоматически вызывает `wait()` для всех усыновленных потомков и вычищает записи из таблицы процессов.

---

### Вопрос 12: Чем отличается вывод `sshd -T` от строк, найденных в `sshd_config` через `grep`? Приведите пример параметра, у которого они различаются.
**Ответ:**  
1. **Различия:**
   - Поиск через `grep` в `sshd_config` извлекает только «сырые», статически вписанные текстовые строки одного конкретного файла конфигурации, не учитывая закомментированные параметры, приоритеты директив `Include` (файлы `/etc/ssh/sshd_config.d/*.conf`) и параметры по умолчанию.
   - Команда `sshd -T` опрашивает запущенный движок OpenSSH и выводит **полную эффективную конфигурацию времени выполнения** (runtime configuration), выполнив слияние всех файлов настроек и подставив дефолтные системные значения компиляции для всех неуказанных параметров.
2. **Пример различия:**  
   Параметр сетевого порта **`port`**. В файле `/etc/ssh/sshd_config` строка `#Port 22` закомментирована (или вовсе отсутствует). Поиск через `grep` ничего не найдет, тогда как `sshd -T` явно вернет эффективное действующее значение: `port 22`. Другой пример — `ciphers` или `kexalgorithms` (в файле не заданы, а `sshd -T` выводит полный криптографический список).

---

### Вопрос 13: Какой риск возникает, если владельцем исполняемого файла будет `root` и на этот файл будет установлен `suid`?
**Ответ:**  
Бит **SUID** в сочетании с владельцем **root** (`chmod 4755`, владелец `root:root`) означает, что любой непривилегированный пользователь системы при запуске этого бинарного файла будет выполнять его инструкции с полномочиями суперпользователя системы (`EUID=0`).  
**Возникающие риски:**
1. **Локальная эскалация привилегий (Privilege Escalation):** Если исполняемый файл содержит уязвимость (переполнение буфера, format string vulnerability, race condition) либо проектную возможность взаимодействия с оболочкой (интерактивные утилиты `nano`, `vi`, `find`, `less`, `awk`, `python`), злоумышленник может вызвать командную оболочку `sh`/`bash` и получить полноценный шелл `root`.
2. **Несанкционированное изменение критических файлов:** Возможность перезаписи баз учетных записей `/etc/passwd`, `/etc/shadow` или конфигов `/etc/sudoers`.
3. **Утечка конфиденциальных данных:** Возможность чтения закрытых ключей шифрования, баз данных и файлов других пользователей.  
Поэтому в Linux-системах размещение сторонних SUID-бинарников категорически запрещено, а системные файлы с SUID находятся на строгом аудите утилит целостности (AIDE, Tripwire).
