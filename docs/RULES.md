# Kumo vulnerability playbook

**657 rules**: 652 in the scanner and 5 in the 2Shell module. Each one sends one request and needs evidence in the answer: the content of the file, a control of the product's own page, or a version inside the affected range. A path that answers 200 is never a finding by itself.

Almost every rule is a plain GET. A few send a harmless test value (a Host or Origin header, TRACE, an `echo` or `id` for two old code execution bugs) and look for it in the answer.

Findings carry a `confidence` field. `confirmed`: the answer held the evidence. `version-inference`: only an advertised version was compared, so check the package before you report it. `fingerprint`: the product is there, nothing more; these are info or low, unless the exposed page is the problem itself.

| severity | count |
|---|---|
| critical | 100 |
| high | 200 |
| medium | 167 |
| low | 123 |
| info | 67 |

| # | severity | rule | path | what it reports |
|---|---|---|---|---|
| 1 | critical | `aem-groovyconsole` | `/groovyconsole` | AEM Groovy Console Discovery |
| 2 | critical | `aws-credentials` | `/.aws/credentials` | AWS Credentials File Exposed |
| 3 | critical | `axiom-digitalocean-key-exposure` | `/.axiom/accounts/do.json` | DigitalOcean Key Exposure via Axiom |
| 4 | critical | `bitbucket-auth-bypass` | `/admin%20/db` | Bitbucket Server > 4.8 - Authentication Bypass |
| 5 | critical | `circarlife-installer` | `/html/setup.html` | CirCarLife - Installer |
| 6 | critical | `commax-credentials-disclosure` | `/overview.asp` | COMMAX Smart Home Ruvie CCTV Bridge DVR - RTSP Credentials Disclosure |
| 7 | critical | `CVE-2024-40711` | `/api/v1/serverinfo` | Veeam Backup & Replication - Unauthenticated |
| 8 | critical | `CVE-2026-18072` | `/?_wplogin=35fe7057ffed92ff7bc5a0b90f302a77fb5843ad6c972294d68da0b0553b3900` | Advanced Responsive Video Embedder 10.8.7/10.8.8 - Hardcoded Backdoor Authentica |
| 9 | critical | `CVE-2026-21445` | `/api/v1/monitor/messages` | Langflow - Broken Access Control |
| 10 | critical | `CVE-2026-42281` | `/cors?url=http://127.0.0.1:8080/version` | MagicMirror <= 2.35.0 - Server-Side Request Forgery |
| 11 | critical | `docker-api` | `/version` | Docker Remote API Exposed |
| 12 | critical | `env-file` | `/.env` | Environment File Exposed |
| 13 | critical | `exposure:/.env` | `/.env` | Environment File Exposed |
| 14 | critical | `exposure:/.env.backup` | `/.env.backup` | .env Backup Exposed |
| 15 | critical | `exposure:/.env.local` | `/.env.local` | .env.local Exposed |
| 16 | critical | `exposure:/.env.production` | `/.env.production` | .env.production Exposed |
| 17 | critical | `exposure:/.env.staging` | `/.env.staging` | .env.staging Exposed |
| 18 | critical | `exposure:/.htpasswd` | `/.htpasswd` | .htpasswd Credentials Exposed |
| 19 | critical | `exposure:/.kube/config` | `/.kube/config` | Kubernetes Config File Exposed |
| 20 | critical | `exposure:/backup.sql` | `/backup.sql` | SQL Backup Exposed |
| 21 | critical | `exposure:/backup.tar.gz` | `/backup.tar.gz` | Backup TAR Exposed |
| 22 | critical | `exposure:/backup.zip` | `/backup.zip` | Backup ZIP Exposed |
| 23 | critical | `exposure:/config.env` | `/config.env` | config.env Exposed |
| 24 | critical | `exposure:/credentials.json` | `/credentials.json` | Credentials JSON Exposed |
| 25 | critical | `exposure:/data.db` | `/data.db` | Data Database Exposed |
| 26 | critical | `exposure:/database.sql` | `/database.sql` | Database SQL Exposed |
| 27 | critical | `exposure:/db.sql` | `/db.sql` | DB SQL Backup Exposed |
| 28 | critical | `exposure:/db.sqlite` | `/db.sqlite` | SQLite Database Exposed |
| 29 | critical | `exposure:/db.sqlite3` | `/db.sqlite3` | SQLite3 Database Exposed |
| 30 | critical | `exposure:/dump.sql` | `/dump.sql` | SQL Dump Exposed |
| 31 | critical | `exposure:/local_settings.py` | `/local_settings.py` | Django Local Settings Exposed |
| 32 | critical | `exposure:/manager/html` | `/manager/html` | Tomcat Manager Open Without a Login |
| 33 | critical | `exposure:/secrets.yaml` | `/secrets.yaml` | Secrets YAML Exposed |
| 34 | critical | `exposure:/service-account.json` | `/service-account.json` | GCP Service Account Key Exposed |
| 35 | critical | `exposure:/site.tar.gz` | `/site.tar.gz` | Site Archive Exposed |
| 36 | critical | `exposure:/terraform.tfstate` | `/terraform.tfstate` | Terraform State Exposed |
| 37 | critical | `exposure:/wp-config.php.bak` | `/wp-config.php.bak` | WP Config Backup Exposed |
| 38 | critical | `exposure:/wp-config.php.orig` | `/wp-config.php.orig` | WP Config Orig Exposed |
| 39 | critical | `exposure:/wp-config.php~` | `/wp-config.php~` | WP Config Backup (~) Exposed |
| 40 | critical | `exposure:/www.tar.gz` | `/www.tar.gz` | www Archive Exposed |
| 41 | critical | `getsimple-installation` | `/admin/install.php` | GetSimple CMS - Installer |
| 42 | critical | `htpasswd` | `/.htpasswd` | .htpasswd Exposed |
| 43 | critical | `jupyter-ipython-unauth` | `/ipython/tree` | Jupyter ipython - Authorization Bypass |
| 44 | critical | `kubernetes-api` | `/api/v1/namespaces` | Kubernetes API Exposed |
| 45 | critical | `misconfigured-docker` | `/images/json` | Docker Container - Misconfiguration Exposure |
| 46 | critical | `npm-token` | `/.npmrc` | .npmrc Token Exposed |
| 47 | critical | `rc-ivanti-ics-old` | `/dana-na/auth/url_admin/welcome.cgi?type=inter` | Ivanti Connect Secure <version>: vulnerable version |
| 48 | critical | `rc-jenkins-home-old` | `/` | Jenkins <version>: vulnerable version |
| 49 | critical | `rc-jenkins-login-old` | `/login` | Jenkins <version>: vulnerable version |
| 50 | critical | `rc-langflow-version-old` | `/api/v1/version` | Langflow <version>: vulnerable version |
| 51 | critical | `react2shell-rsc-flight` | `/` | React2Shell: React Server Components RCE (CVE-2025-55182) |
| 52 | critical | `spring-heapdump` | `/actuator/heapdump` | Spring Actuator Heap Dump |
| 53 | critical | `spring-management-heapdump` | `/management/heapdump` | Spring /management Heap Dump |
| 54 | critical | `sql-dump` | `/dump.sql` | SQL Dump Exposed |
| 55 | critical | `ssh-private-key` | `/id_rsa` | SSH Private Key Exposed |
| 56 | critical | `tpl-apache-path-traversal` | `/cgi-bin/.%2e/%2e%2e/%2e%2e/%2e%2e/etc/passwd` | Apache Path Traversal RCE (CVE-2021-41773) |
| 57 | critical | `tpl-confluence-ognl` | `/login.action` | Confluence OGNL RCE (CVE-2022-26134) |
| 58 | critical | `tpl-drupalgeddon2` | `/user/register?element_parents=account/mail/%23value&ajax_form=1&_wrapper_format=drupal_ajax` | Drupalgeddon2 RCE (CVE-2018-7600) |
| 59 | critical | `tpl-elasticsearch` | `/` (port 9200) | Elasticsearch Exposed (v<version>) |
| 60 | critical | `tpl-mongo-express` | `/db/admin/` | Mongo Express Open Without a Login |
| 61 | critical | `tpl-struts-ognl-rce` | `/` | Apache Struts RCE (CVE-2017-5638) |
| 62 | critical | `tpl-struts-webconsole` | `/struts/webconsole.html` | Apache Struts Webconsole Exposed |
| 63 | critical | `tpl-tomcat-cgi-rce` | `/cgi-bin/test.bat?&dir` | Tomcat CGI RCE (CVE-2019-0232) |
| 64 | critical | `tpl-weblogic-console-bypass` | `/console/images/%252E%252E%252Fconsole.portal` | Oracle WebLogic Console Bypass (CVE-2020-14882) |
| 65 | critical | `tpl-wp-plugin-backup-backup` | `/wp-content/plugins/backup-backup/readme.txt` | Backup Migration <version>: vulnerable version |
| 66 | critical | `tpl-wp-plugin-litespeed-cache` | `/wp-content/plugins/litespeed-cache/readme.txt` | LiteSpeed Cache <version>: vulnerable version |
| 67 | critical | `tpl-wp-plugin-wp-automatic` | `/wp-content/plugins/wp-automatic/readme.txt` | WP Automatic <version>: vulnerable version |
| 68 | critical | `tpl-wp-plugin-wp-file-manager` | `/wp-content/plugins/wp-file-manager/readme.txt` | WP File Manager <version>: vulnerable version |
| 69 | critical | `tugboat-config-exposure` | `/.tugboat` | Tugboat Configuration File Exposure |
| 70 | critical | `vbulletin2shell-old` | `/` | vBulletin2Shell: unauthenticated RCE (CVE-2026-137330) |
| 71 | critical | `webshell-404-decoy` | `/404.php` | Backdoor disguised as 404 handler |
| 72 | critical | `webshell-alfa` | `/alfa.php` | ALFA TEaM Web Shell Present |
| 73 | critical | `webshell-alfa-data` | `/wp-includes/ALFA_DATA/` | ALFA Shell Data Directory Present |
| 74 | critical | `webshell-antsword-proxy` | `/.antproxy.php` | AntSword Proxy Backdoor Present |
| 75 | critical | `webshell-aspx` | `/cmd.aspx` | ASPX Web Shell Present |
| 76 | critical | `webshell-b374k` | `/b374k.php` | b374k Web Shell Present |
| 77 | critical | `webshell-bypass` | `/bypass.php` | Symlink/Bypass Shell Present |
| 78 | critical | `webshell-c99` | `/c99.php` | C99 Web Shell Present |
| 79 | critical | `webshell-c99-alt` | `/images/c99.php` | C99 Web Shell Present (alt path) |
| 80 | critical | `webshell-cmd-php` | `/cmd.php` | Command-execution Shell Present |
| 81 | critical | `webshell-filesman` | `/filesman.php` | FilesMan Web Shell Present |
| 82 | critical | `webshell-generic-shell-php` | `/shell.php` | Generic PHP Web Shell Present |
| 83 | critical | `webshell-generic-uploads` | `/wp-content/uploads/shell.php` | Generic PHP Web Shell in uploads |
| 84 | critical | `webshell-indoxploit` | `/idx.php` | IndoXploit Web Shell Present |
| 85 | critical | `webshell-jsp` | `/cmd.jsp` | JSP Web Shell Present |
| 86 | critical | `webshell-marijuana` | `/marijuana.php` | Marijuana Web Shell Present |
| 87 | critical | `webshell-mini` | `/mini.php` | Mini Shell Present |
| 88 | critical | `webshell-p0wny` | `/p0wny.php` | p0wny Web Shell Present |
| 89 | critical | `webshell-phpshell` | `/phpshell.php` | PHP-Shell Console Present |
| 90 | critical | `webshell-priv8` | `/priv8.php` | Priv8 Web Shell Present |
| 91 | critical | `webshell-r57` | `/r57.php` | R57 Web Shell Present |
| 92 | critical | `webshell-uploader` | `/up.php` | File Uploader Backdoor Present |
| 93 | critical | `webshell-wordpress-plugin` | `/wp-content/plugins/hello.php` | Backdoored WordPress Plugin Shell |
| 94 | critical | `webshell-wp-config-decoy` | `/wp-content/wp-config.php` | Backdoor disguised as wp-config |
| 95 | critical | `webshell-wso` | `/wso.php` | WSO Web Shell Present |
| 96 | critical | `webshell-wso-upload` | `/wp-content/uploads/wso.php` | WSO Web Shell Present (uploads) |
| 97 | critical | `wp-config-bak` | `/wp-config.php.bak` | WordPress Config Backup Exposed |
| 98 | critical | `wp-install` | `/wp-admin/install.php?step=1` | WordPress Exposed Installation |
| 99 | critical | `wp-woocommerce-email-verification` | `/my-account/?alg_wc_ev_verify_email=eyJpZCI6MSwiY29kZSI6MH0=` | Email Verification for WooCommerce < 1.8.2 - Loose Comparison to Authentication  |
| 100 | critical | `zipline-installer` | `/setup` | Zipline - Installer |
| 101 | high | `adguard-installer` | `/control/install/get_addresses` | AdGuard - Installation |
| 102 | high | `administrate-dashboard` | `/admin` | Administrate Dashboard Exposure |
| 103 | high | `aem-explorer-nodetypes` | `/crx/explorer/nodetypes/index.jsp` | Adobe AEM Explorer NodeTypes Exposure |
| 104 | high | `aem-felix-console` | `/system/console/bundles` | AEM Felix console open without a login |
| 105 | high | `apache-nifi-unauth` | `/nifi-api/access/config` | Apache NiFi - Unauthenticated Access |
| 106 | high | `apache-zeppelin-unauth` | `/api/security/ticket` | Apache Zeppelin - Unauthenticated Access |
| 107 | high | `artifactory-anonymous-deploy` | `/artifactory/ui/repodata?deploy=true` | Artifactory anonymous deploy |
| 108 | high | `asus-rtn16-default-login` | `/` | ASUS RT-N16 router admin open without a login |
| 109 | high | `atom-sync-remote` | `/.remote-sync.json` | Atom Synchronization Exposure |
| 110 | high | `auth-json` | `/auth.json` | Auth.json File - Disclosure |
| 111 | high | `azuracast-installer` | `/setup/register` | AzuraCast - Unfinished Installation |
| 112 | high | `brickcom-camera-unauth-snapshot` | `/ONVIF/media.cgi?action=getSnapshot` | Brickcom Camera - Unauthenticated Snapshot Access |
| 113 | high | `call-com-installer` | `/auth/setup` | Call.com Setup Page - Exposure |
| 114 | high | `clickhouse-unauth-api` | `/?query=SHOW%20DATABASES` | ClickHouse API Database Interface - Improper Authorization |
| 115 | high | `clockwork-dashboard-exposure` | `/__clockwork/latest` | Clockwork Dashboard Exposure |
| 116 | high | `collibra-properties` | `/collibra.properties` | Collibra Properties Exposure |
| 117 | high | `concrete-installer` | `/index.php/install` | Concrete Installer |
| 118 | high | `config-properties` | `/config.properties` | Config Properties Exposure |
| 119 | high | `confluence-installer` | `/setup/setupcluster-start.action` | Confluence Installation Page - Exposure |
| 120 | high | `connectwise-setup` | `/SetupWizard.aspx` | ConnectWise Setup Wizard - Exposure |
| 121 | high | `cube-105-install` | `/wizard/wizard.cs` | Cube-105 - Exposed Installation |
| 122 | high | `CVE-2025-55523` | `/download_work_dir_file?path=/etc/passwd` | Agent-Zero 0.8.0 - 0.9.4 - Arbitrary File Download |
| 123 | high | `CVE-2026-29066` | `/etc/passwd` | /etc/passwd readable through the web server (path traversal) |
| 124 | high | `CVE-2026-4020` | `/wp-json/gravitysmtp/v1/tests/mock-data?page=gravitysmtp-settings` | Gravity SMTP WordPress Plugin - Sensitive Information Exposure |
| 125 | high | `darkstat-detect` | `/darkstat/` | Detect Darkstat Reports |
| 126 | high | `deos-openview-panel` | `/client/index.html` | DEOS OPENview Admin Panel Unauthenticated Access |
| 127 | high | `detect-drone-config` | `/.drone.yml` | Drone - Configuration Detection |
| 128 | high | `django-secret-key` | `/manage.py` | Django Secret Key Exposure |
| 129 | high | `docker-compose` | `/docker-compose.yml` | docker-compose.yml Exposed |
| 130 | high | `dockercfg-config` | `/.dockercfg` | Detect .dockercfg |
| 131 | high | `dot-credentials-exposure` | `/.credentials` | Dot Credentials - Exposure |
| 132 | high | `druid-monitor` | `/druid/index.html` | Alibaba Druid Monitor Unauthorized Access |
| 133 | high | `drupal-install` | `/install.php?profile=default` | Drupal Install |
| 134 | high | `easy-wi-installer` | `/install/install.php` | Easy-WI Installation Page - Exposure |
| 135 | high | `easyimage-downphp-lfi` | `/application/down.php?dw=config/config.php` | EasyImage down.php - Arbitrary File Read |
| 136 | high | `elasticsearch` | `/_cluster/health` | Elasticsearch Exposed |
| 137 | high | `elmah-log-file` | `/elmah` | ELMAH Exposure |
| 138 | high | `emlog-installer` | `/install.php` | Emlog Pro - Installation |
| 139 | high | `esmtprc-config` | `/.esmtprc` | eSMTP - Config Discovery |
| 140 | high | `exposure:/.env.dev` | `/.env.dev` | .env.dev Exposed |
| 141 | high | `exposure:/.git/config` | `/.git/config` | .git Config Exposed |
| 142 | high | `exposure:/.git/index` | `/.git/index` | .git Index Exposed |
| 143 | high | `exposure:/.git/logs/HEAD` | `/.git/logs/HEAD` | .git Log Exposed |
| 144 | high | `exposure:/.hg/hgrc` | `/.hg/hgrc` | Mercurial Config Exposed |
| 145 | high | `exposure:/.npmrc` | `/.npmrc` | .npmrc with a registry token Exposed |
| 146 | high | `exposure:/.svn/entries` | `/.svn/entries` | SVN Entries Exposed |
| 147 | high | `exposure:/.svn/wc.db` | `/.svn/wc.db` | SVN Database Exposed |
| 148 | high | `exposure:/_profiler/` | `/_profiler/` | Symfony Profiler Exposed |
| 149 | high | `exposure:/actuator/env` | `/actuator/env` | Spring Actuator /env (configuration) |
| 150 | high | `exposure:/actuator/trace` | `/actuator/trace` | Spring Actuator /trace (requests of other users) |
| 151 | high | `exposure:/application.properties` | `/application.properties` | Spring Properties Exposed |
| 152 | high | `exposure:/application.yml` | `/application.yml` | Spring YAML Config Exposed |
| 153 | high | `exposure:/config.yaml` | `/config.yaml` | config.yaml with credentials Exposed |
| 154 | high | `exposure:/config.yml` | `/config.yml` | config.yml with credentials Exposed |
| 155 | high | `exposure:/docker-compose.yaml` | `/docker-compose.yaml` | Docker Compose YAML Exposed |
| 156 | high | `exposure:/docker-compose.yml` | `/docker-compose.yml` | Docker Compose File Exposed |
| 157 | high | `exposure:/management/configprops` | `/management/configprops` | Spring /management/configprops (configuration) |
| 158 | high | `exposure:/management/env` | `/management/env` | Spring /management/env (configuration) |
| 159 | high | `exposure:/management/httpexchanges` | `/management/httpexchanges` | Spring /management/httpexchanges (requests of other users) |
| 160 | high | `exposure:/management/httptrace` | `/management/httptrace` | Spring /management/httptrace (requests of other users) |
| 161 | high | `exposure:/management/logfile` | `/management/logfile` | Spring /management/logfile (application log) |
| 162 | high | `exposure:/settings.py` | `/settings.py` | Django Settings Exposed |
| 163 | high | `exposure:/solr/` | `/solr/` | Apache Solr Admin Open |
| 164 | high | `exposure:/storage/logs/laravel.log` | `/storage/logs/laravel.log` | Laravel Log Exposed |
| 165 | high | `exposure:/terraform.tfvars` | `/terraform.tfvars` | Terraform Vars Exposed |
| 166 | high | `exposure:/WEB-INF/classes/` | `/WEB-INF/classes/` | Java Classes Directory Listing |
| 167 | high | `exposure:/WEB-INF/web.xml` | `/WEB-INF/web.xml` | Java WEB-INF/web.xml Exposed |
| 168 | high | `exposure:/web.config` | `/web.config` | IIS web.config Exposed |
| 169 | high | `exposure:/wp-content/debug.log` | `/wp-content/debug.log` | WordPress Debug Log Exposed |
| 170 | high | `exposure:/wp-includes/version.php` | `/wp-includes/version.php` | WordPress PHP Source Served as Text |
| 171 | high | `eyoucms-installer` | `/install/index.php` | EyouCMS - Installation |
| 172 | high | `filestash-admin-config` | `/admin/setup` | Filestash Admin Password Configuration |
| 173 | high | `freescout-installer` | `/install` | FreeScout Installer Exposure |
| 174 | high | `freshrss-installer` | `/i/?rid` | FreshRSS - Installation |
| 175 | high | `freshrss-unauth` | `/i/?a=logs` | Freshrss Admin Dashboard - Exposed |
| 176 | high | `ftp-credentials-exposure` | `/ftpsync.settings` | FTP Credentials Exposure |
| 177 | high | `ftpconfig` | `/.ftpconfig` | Atom remote-ssh ftpconfig Exposure |
| 178 | high | `fusionauth-admin-setup` | `/admin/setup-wizard` | FusionAuth Exposed Admin Setup |
| 179 | high | `git-config` | `/.git/config` | Git Config Exposed |
| 180 | high | `git-credentials-disclosure` | `/.git-credentials` | Git Credentials - Detect |
| 181 | high | `git-head` | `/.git/HEAD` | Git HEAD Exposed |
| 182 | high | `gitlab-uninitialized-password` | `/users/sign_in` | Uninitialized GitLab instances |
| 183 | high | `gocd-cruise-configuration` | `/go/add-on/business-continuity/api/cruise_config` | GoCd Cruise Configuration disclosure |
| 184 | high | `growi-installer` | `/installer` | GROWI Installer - Exposure |
| 185 | high | `hikvision-env` | `/artemis/env` | Hikvision Springboot Env Actuator - Detect |
| 186 | high | `htpasswd-detection` | `/.htpasswd` | Apache htpasswd Config - Detect |
| 187 | high | `http-etcd-unauthenticated-api-data-leak` | `/v2/auth/roles` | etcd Unauthenticated HTTP API Leak |
| 188 | high | `http-etcd-unauthenticated-raft` | `/members` | etcd RAFT Unauthenticated API |
| 189 | high | `icinga-installer` | `/icingaweb2/setup` | Icinga Web 2 Installer Exposure |
| 190 | high | `invicti-enterprise-installer` | `/wizard/database/` | Invicti Enterprise Installation Page - Exposure |
| 191 | high | `jackett-installer` | `/configure` | Jackett - Installer |
| 192 | high | `jackett-unauth` | `/UI/Dashboard` | Jackett UI - Unauthenticated |
| 193 | high | `laravel-debug` | `/_ignition/health-check` | Laravel Debug Mode / Ignition |
| 194 | high | `laravel-log-file` | `/storage/logs/laravel.log` | Laravel log file publicly accessible |
| 195 | high | `laravel-nova-unauth` | `/nova/dashboards/main` | Laravel Nova - Unauthenticated Admin Panel Access |
| 196 | high | `laravel-passport-keys-exposed` | `/storage/oauth-private.key` | Laravel Passport - OAuth2 Keys Exposed |
| 197 | high | `laravel-sessions-exposure` | `/storage/framework/sessions/` | Laravel Sessions Folder Exposure |
| 198 | high | `laravel-terminal-exposure` | `/asf/terminal` | Laravel Terminal - Exposed |
| 199 | high | `librenms-installer` | `/install/checks` | LibreNMS Installation Page - Exposure |
| 200 | high | `lucee-unset-credentials` | `/lucee/admin/web.cfm` | Lucee - Unset Credentials |
| 201 | high | `lvmeng-uts-disclosure` | `/webapi/v1/system/accountmanage/account` | Lvmeng - UTS Disclosure |
| 202 | high | `magento-config-disclosure` | `/app/etc/local.xml` | Magento Configuration Panel - Detect |
| 203 | high | `magento-installer` | `/index.php/install/` | Magento Installation Wizard |
| 204 | high | `manage-engine-ad-search` | `/ADSearch.cc?methodToCall=search` | Manage Engine AD Search |
| 205 | high | `mlflow-unauth` | `/ajax-api/2.0/preview/mlflow/experiments/get?experiment_id=0` | Mlflow - Unauthenticated Access |
| 206 | high | `modx-installer` | `/setup/` | ModX CMS - Unfinished Installation |
| 207 | high | `msmtp-config` | `/.msmtprc` | Msmtp - Config Exposure |
| 208 | high | `mysql-config-exposure` | `/.my.cnf` | MySQL Conifg - Exposure |
| 209 | high | `nagios-logserver-installer` | `/nagioslogserver/install` | Nagios Log Server - Install |
| 210 | high | `nginx2root-http2` | `/` | nginx HTTP/2 memory corruption, NGINX2Root (CVE-2026-123007) |
| 211 | high | `onlyoffice-installer` | `/Wizard.aspx` | OnlyOffice Wizard Page - Exposure |
| 212 | high | `openbmcs-secret-disclosure` | `/debug/` | OpenBMCS 2.4 - Information Disclosure |
| 213 | high | `openemr-setup-installer` | `/setup.php` | OpenEMR Setup Installation Page - Exposure |
| 214 | high | `openfire-setup` | `/setup/index.jsp` | Openfire Setup - Exposure |
| 215 | high | `openstack-user-secrets` | `/user_secrets.yml` | OpenStack User Secrets Exposure |
| 216 | high | `orangehrm-installer` | `/installer/installerUI.php` | OrangeHrm Installer |
| 217 | high | `osticket-installer` | `/upload/setup/install.php` | osTicket Installer Panel - Detect |
| 218 | high | `parameters-config` | `/parameters.yml` | Parameters.yml - File Discovery |
| 219 | high | `pcoweb-unauth` | `/config/pw_left_bar.html` | pCOWeb - Unauth |
| 220 | high | `phalcon-framework-source` | `/anything_here` | Phalcon Framework - Source Code Leakage |
| 221 | high | `photoprism-unauth-exposure` | `/api/v1/config` | PhotoPrism - Unauthenticated Exposure |
| 222 | high | `php2shell-unpatched-php` | `/` | PHP Runtime Unpatched for php2shell RCE (CVE-2026-109618/109619) |
| 223 | high | `phpbb-installer` | `/install/app.php` | phpBB Installation File Exposure |
| 224 | high | `phpipam-installer` | `/index.php?page=install` | PHP IPAM Installation Page - Exposed |
| 225 | high | `phpmyfaq-installer` | `/setup/index.php` | phpMyFAQ Installation - Exposure |
| 226 | high | `pmm-installer` | `/password-page/ovf/account-credentials-ovf` | PMM Installation Wizard |
| 227 | high | `poste-io-installer` | `/admin/install/server` | Poste.io - Installer |
| 228 | high | `private-key-exposure` | `/node_modules/mqtt/test/helpers/` | Private key exposure via helper detector |
| 229 | high | `profittrailer-installer` | `/setup/license` | ProfitTrailer Setup Page - Exposure |
| 230 | high | `prometheus-unauth` | `/config` | Prometheus Monitoring System - Unauthenticated |
| 231 | high | `qihang-media-disclosure` | `/xml/User/User.xml` | QiHang Media Web Digital Signage 3.0.9 - Cleartext Credentials Disclosure |
| 232 | high | `rack-mini-profiler` | `/?pp=env` | rack-mini-profiler - Environment Information Disclosure |
| 233 | high | `rails-database-config` | `/config/database.yml` | Ruby on Rails Database Configuration File - Detect |
| 234 | high | `rc-aem-console` | `/system/console` | AEM Web Console Open Without a Login |
| 235 | high | `rc-grafana-old` | `/api/health` | Grafana <version>: vulnerable version |
| 236 | high | `rc-roundcube-changelog` | `/CHANGELOG.md` | Roundcube <version>: vulnerable version |
| 237 | high | `rc-sap-netweaver` | `/developmentserver/metadatauploader` | SAP Visual Composer Uploader Reachable |
| 238 | high | `rc-vite-dev` | `/@vite/client` | Vite Dev Server Exposed |
| 239 | high | `redmine-config` | `/configuration.yml` | Redmine Configuration File - Detect |
| 240 | high | `revive-adserver-installer` | `/www/admin/install.php?action=welcome` | Revive Adserver - Exposed Installer |
| 241 | high | `rexify-config-exposure` | `/Rexfile` | Rexify Configuration - Exposure |
| 242 | high | `robomongo-credential` | `/db/robomongo.json` | RoboMongo Credential - Exposure |
| 243 | high | `rubygems-credentials-exposure` | `/.gem/credentials` | Ruby Gem::ConfigFile Credential - Exposure |
| 244 | high | `ruckus-smartzone-install` | `/adminweb/` | Ruckus SmartZone Exposed Installation |
| 245 | high | `ruckus-unleashed-install` | `/admin/wizard.jsp` | Ruckus Unleashed Exposed Installation |
| 246 | high | `s3cfg-config` | `/.s3cfg` | S3CFG Configuration - Detect |
| 247 | high | `sabnzbd-installer` | `/sabnzbd/wizard/` | SABnzbd Quick-Start Wizard - Exposure |
| 248 | high | `saltbo-zpan-installer` | `/api/system/options/core.email` | Saltbo/zpan Installer - Exposure |
| 249 | high | `searchreplacedb2-exposure` | `/searchreplacedb2.php` | Safe Search Replace Exposure |
| 250 | high | `secnet-info-leak` | `/actpt_5g.data` | Secnet Intelligent Routing System actpt_5g.data - Information Leak |
| 251 | high | `selenium-exposure` | `/wd/hub` | Selenium - Node Exposure |
| 252 | high | `service-pwd` | `/_vti_pvt/service.pwd` | service.pwd - Sensitive Information Disclosure |
| 253 | high | `servicenow-title-injection` | `/login.do?jvar_page_title=<style><foo>Injected Title</foo></style>` | Service Now - Title Injection |
| 254 | high | `servicestack-requestlogs` | `/requestlogs` | ServiceStack Request Logs - Unauthenticated Access |
| 255 | high | `sftp-credentials-exposure` | `/sftp-config.json` | SFTP Configuration File - Credentials Exposure |
| 256 | high | `sftp-deployment-config` | `/deployment-config.json` | Atom SFTP Configuration File - Detect |
| 257 | high | `sftpgo-admin-setup` | `/web/admin/setup` | SFTPGo Admin - Setup |
| 258 | high | `shopware-installer` | `/public/recovery/install/index.php` | Shopware Installer |
| 259 | high | `sick-beard-xss` | `/config/postProcessing/testNaming?pattern=%3Csvg/onload=alert(document.domain)%3E` | Sickbeard - Cross-Site Scripting |
| 260 | high | `simatic-dashboard-exposed` | `/Portal0000.htm` | Siemens SIMATIC 300 Dashboard - Exposed |
| 261 | high | `socks5-vpn-config` | `/backup/config.xml` | Socks5 VPN - Sensitive File Disclosure |
| 262 | high | `solar-log-authbypass` | `/lan.html` | Solar-Log 500 2.8.2 - Incorrect Access Control |
| 263 | high | `sphinxsearch-config` | `/config/development.sphinx.conf` | Sphinx Search Config - Exposure |
| 264 | high | `spip-install` | `/ecrire/?exec=install` | SPIP Install - Exposure |
| 265 | high | `spring-actuator-env` | `/actuator/env` | Spring Actuator /env Exposed |
| 266 | high | `strongshop-installer` | `/install/index.html` | StrongShop Installer - Exposure |
| 267 | high | `symfony-database-config` | `/config/databases.yml` | Symfony Database Configuration File - Detect |
| 268 | high | `symfony-debug` | `/admin_dev.php` | Symfony Debug Mode |
| 269 | high | `symfony-profiler` | `/_profiler/empty/search/results?limit=10` | Symfony Profiler - Detect |
| 270 | high | `tasmota-install` | `/install/` | Tasmota Installer Exposure |
| 271 | high | `tautulli-install` | `/welcome` | Tautulli - Exposed Installation |
| 272 | high | `terraform-tfstate-exposure` | `/terraform.tfstate` | Terraform State - File Exposure |
| 273 | high | `testrail-install` | `/index.php?/installer` | TestRail Installation Wizard |
| 274 | high | `tpl-consul-agent` | `/v1/agent/self` | Consul Agent API Exposed |
| 275 | high | `tpl-cors-reflect-creds` | `/api/` | CORS Trusts Any Origin With Credentials |
| 276 | high | `tpl-hadoop-yarn` | `/ws/v1/cluster/info` | Hadoop YARN REST API Exposed |
| 277 | high | `tpl-jenkins-api` | `/jenkins/api/json` | Jenkins Anonymous Read Access |
| 278 | high | `tpl-jenkins-root-api` | `/api/json` | Jenkins Anonymous Read Access |
| 279 | high | `tpl-laravel-ignition-health` | `/_ignition/health-check` | Laravel Ignition Health Check |
| 280 | high | `tpl-laravel-ignition-rce` | `/_ignition/execute-solution` | Laravel Ignition execute-solution Reachable |
| 281 | high | `tpl-werkzeug-console` | `/console` | Werkzeug Debugger Console Exposed |
| 282 | high | `tpl-wp-plugin-duplicator` | `/wp-content/plugins/duplicator/readme.txt` | Duplicator <version>: vulnerable version |
| 283 | high | `tpl-wp-plugin-really-simple-ssl` | `/wp-content/plugins/really-simple-ssl/readme.txt` | Really Simple Security <version>: vulnerable version |
| 284 | high | `tpl-wp-plugin-revslider` | `/wp-content/plugins/revslider/readme.txt` | Slider Revolution <version>: vulnerable version |
| 285 | high | `unauth-axyom-network-manager` | `/home` | Unauthenticated Axyom Network Manager |
| 286 | high | `unauth-ckfinder` | `/ckfinder/ckfinder.html` | CKFinder - Unauthenticated Exposure |
| 287 | high | `unauth-etcd-server` | `/v2/keys/` | Etcd Server - Unauthenticated Access |
| 288 | high | `unauth-hoteldruid-panel` | `/hoteldruid/inizio.php` | Hoteldruid Management Panel Access |
| 289 | high | `unauth-wavink-panel` | `/wifi_base.shtml` | Wavlink Panel - Unauthenticated Access |
| 290 | high | `unauthenticated-airflow-instance` | `/admin/` | Unauthenticated Airflow Instance |
| 291 | high | `unauthenticated-lansweeper` | `/Default.aspx` | Unauthenticated Lansweeper Instance |
| 292 | high | `unauthenticated-prtg` | `/sensorlist.htm` | PRTG Traffic Grapher - Unauthenticated Access |
| 293 | high | `unauthenticated-zipkin` | `/config.json` | Zipkin Discovery |
| 294 | high | `unauthorized-hp-printer` | `/SSI/Auth/ip_snmp.htm` | Unauthorized HP Printer |
| 295 | high | `unifi-wizard-install` | `/manage/wizard/` | UniFi Wizard Installer |
| 296 | high | `ventrilo-config` | `/ventrilo_srv.ini` | Ventrilo Configuration File - Detect |
| 297 | high | `webshell-adminer-drop` | `/adminer-4.8.1.php` | Adminer dropped as a shell |
| 298 | high | `wordpress-total-upkeep-backup-download` | `/wp-content/plugins/boldgrid-backup/cron/restore-info.json` | WordPress Total Upkeep Database and Files Backup Download |
| 299 | high | `wp-config-setup` | `/wp-admin/setup-config.php?step=1` | WordPress Setup Configuration |
| 300 | high | `wpconfig-aws-keys` | `/wp-config.php.bak` | AWS S3 keys Leak |
| 301 | medium | `adminer` | `/adminer.php` | Adminer Reachable |
| 302 | medium | `aem-acs-common` | `/etc/acs-commons/jcr-compare.html` | Adobe AEM ACS Common Exposure |
| 303 | medium | `aem-dump-contentnode` | `/content.infinity.json` | AEM Dump Content Node Properties |
| 304 | medium | `aem-offloading-browser` | `/libs/granite/offloading/content/view.html` | Adobe AEM Offloading Browser |
| 305 | medium | `aem-security-users` | `/libs/granite/security/content/useradmin.html` | Adobe AEM Security Users Exposure |
| 306 | medium | `amr-printer-management-unauth` | `/amr` | AMR Printer Management Dashboard - Exposure |
| 307 | medium | `apache-hive-config` | `/conf` | Apache Hive Configuration - Exposure |
| 308 | medium | `apache-kyuubi-config` | `/engine-ui/0.0.0.0:4040/environment/` | Apache Kyuubi - Configuration Exposure |
| 309 | medium | `apache-pinot-config` | `/appconfigs` | Apache Pinot - Exposure |
| 310 | medium | `apache-polaris-metrics-exposure` | `/q/metrics` | Apache Polaris - Information Disclosure |
| 311 | medium | `apollo-adminservice-unauth` | `/apps` | Apollo Admin Service - Unauthenticated Access |
| 312 | medium | `appspec-yml-disclosure` | `/appspec.yml` | Appspec YML/YAML - Detect |
| 313 | medium | `appveyor-configuration-file` | `/.appveyor.yml` | AppVeyor Configuration Page - Detect |
| 314 | medium | `aspnet-launchsettings-exposure` | `/Properties/launchSettings.json` | ASP.NET Launch Settings - Exposure |
| 315 | medium | `aws-config` | `/.aws/config` | AWS Configuration - Detect |
| 316 | medium | `aws-s3-explorer` | `/index.html` | Amazon Web Services S3 Explorer - Detect |
| 317 | medium | `azure-functions-hostjson-exposure` | `/host.json` | Azure Functions host.json Configuration Exposure |
| 318 | medium | `azure-instrumentation-key-exposure` | `/appsettings.json` | Azure Instrumentation Key - Exposure |
| 319 | medium | `azure-pipelines-exposed` | `/.azure-pipelines.yml` | Azure Pipelines Configuration File Disclosure |
| 320 | medium | `behat-config` | `/behat.yml` | Behat Configuration File - Detect |
| 321 | medium | `bitrix-log-file-disclosure` | `/bitrix/modules/updater.log` | Bitrix Site Manager - Log File Disclosure |
| 322 | medium | `cacti-guest-access-enabled` | `/graph_view.php` | Cacti - Guest User Access Enabled |
| 323 | medium | `cacti-log-exposure` | `/cacti/log/cacti.log` | Cacti Log - Exposure |
| 324 | medium | `cgi-printenv` | `/cgi-bin/printenv.pl` | Test CGI Script - Detect |
| 325 | medium | `circleci-ssh-config` | `/.circleci/ssh-config` | CircleCI SSH Configuration - Detect |
| 326 | medium | `claude-settings-exposure` | `/.claude/settings.json` | Claude Code Project Settings Exposure |
| 327 | medium | `cloud-config` | `/cloud-config.yml` | Cloud Config File Exposure |
| 328 | medium | `cobbler-exposed-directory` | `/cobbler/` | Exposed Cobbler Directories |
| 329 | medium | `configuration-listing` | `/config/` | Sensitive Configuration Files Listing - Detect |
| 330 | medium | `coolify-register-account` | `/register` | Coolify Register User Account - Enabled |
| 331 | medium | `craftcms-log-disclosure` | `/storage/logs/web.log` | Craft CMS - Log File Disclosure |
| 332 | medium | `credentials-json` | `/credentials.json` | Credentials File Disclosure |
| 333 | medium | `CVE-2024-13126` | `/wp-content/uploads/download-manager-files/` | WordPress Download Manager < 3.3.07 - Unauthenticated Data Exposure |
| 334 | medium | `CVE-2024-30570` | `/debuginfo.htm` | Netgear R6850 - Information Disclosure |
| 335 | medium | `CVE-2024-45591` | `/xwiki/rest/wikis/xwiki/spaces/Main/pages/WebHome/history` | XWiki Platform - Unauthorized Document History Access |
| 336 | medium | `CVE-2024-54764` | `/login/hostinfo2.cgi` | ipTIME A2004 - Unauthorized Access |
| 337 | medium | `CVE-2025-58226` | `/wp-admin/admin-ajax.php?action=fb3d_send_posts` | WordPress 3D FlipBook Plugin <= 1.16.17 - Sensitive Information Exposure |
| 338 | medium | `CVE-2026-0717` | `/wp-json/lottiefiles/v1/settings/` | LottieFiles for Gutenberg <= 3.0.0 - Unauthenticated Settings Disclosure |
| 339 | medium | `CVE-2026-13153` | `/wp-json/essential-blocks/v1/products?per_page=20` | Essential Blocks < 6.4.0 - Information Disclosure |
| 340 | medium | `CVE-2026-27796` | `/api/trpc/integration.all` | Homarr < 1.54.0 - Information Disclosure |
| 341 | medium | `CVE-2026-67208` | `/h2-console/` | H2 database console exposed |
| 342 | medium | `CVE-2026-6826` | `/ccm/system/dialogs/file/usage/1` | Concrete CMS <9.5.1 - Unauthenticated File Usage Disclosure |
| 343 | medium | `CVE-2026-8236` | `/index.php/ccm/system/dialogs/file/usage/1` | Concrete CMS <9.5.1 - Unauthenticated File-Usage Internal Metadata Disclosure |
| 344 | medium | `db-xml-file` | `/db.xml` | db.xml File - Detect |
| 345 | medium | `docker-registry` | `/v2/_catalog` | Docker Registry Listing |
| 346 | medium | `environment-rb` | `/environment.rb` | Environment Ruby File Disclosure |
| 347 | medium | `espeasy-installer` | `/ESPEasy` | ESPEasy Installation Exposure |
| 348 | medium | `exposed-alps-spring` | `/profile` | Exposed Spring Data REST Application-Level Profile Semantics (ALPS) |
| 349 | medium | `exposed-hg` | `/.hg/hgrc` | HG Configuration - Detect |
| 350 | medium | `exposed-nomad` | `/ui/jobs` | Nomad - Exposed Jobs |
| 351 | medium | `exposed-sharepoint-list` | `/_vti_bin/lists.asmx?WSDL` | Sharepoint List - Detect |
| 352 | medium | `exposure:/actuator/dump` | `/actuator/dump` | Spring Actuator Thread Dump |
| 353 | medium | `exposure:/actuator/prometheus` | `/actuator/prometheus` | Spring Actuator /prometheus (metrics) |
| 354 | medium | `exposure:/adminer.php` | `/adminer.php` | Adminer Reachable |
| 355 | medium | `exposure:/adminer/` | `/adminer/` | Adminer Reachable |
| 356 | medium | `exposure:/backup/` | `/backup/` | Directory Listing: /backup/ |
| 357 | medium | `exposure:/backups/` | `/backups/` | Directory Listing: /backups/ |
| 358 | medium | `exposure:/debug/pprof/` | `/debug/pprof/` | Go pprof Exposed |
| 359 | medium | `exposure:/debug/vars` | `/debug/vars` | Go debug/vars Exposed |
| 360 | medium | `exposure:/encryptionkeys/` | `/encryptionkeys/` | Directory Listing: /encryptionkeys/ |
| 361 | medium | `exposure:/error_log` | `/error_log` | Error Log Exposed |
| 362 | medium | `exposure:/ftp/` | `/ftp/` | Directory Listing: /ftp/ |
| 363 | medium | `exposure:/info.php` | `/info.php` | phpinfo (info.php) Exposed |
| 364 | medium | `exposure:/kubernetes.yml` | `/kubernetes.yml` | Kubernetes Config Exposed |
| 365 | medium | `exposure:/log/error.log` | `/log/error.log` | Error Log Exposed |
| 366 | medium | `exposure:/logs/` | `/logs/` | Directory Listing: /logs/ |
| 367 | medium | `exposure:/logs/error.log` | `/logs/error.log` | Error Log File Exposed |
| 368 | medium | `exposure:/management/prometheus` | `/management/prometheus` | Spring /management/prometheus (metrics) |
| 369 | medium | `exposure:/management/threaddump` | `/management/threaddump` | Spring /management/threaddump |
| 370 | medium | `exposure:/manager/status` | `/manager/status` | Tomcat Status Open Without a Login |
| 371 | medium | `exposure:/phpinfo.php` | `/phpinfo.php` | phpinfo() Exposed |
| 372 | medium | `exposure:/phpmyadmin/` | `/phpmyadmin/` | phpMyAdmin Reachable |
| 373 | medium | `exposure:/phpmyadmin/index.php` | `/phpmyadmin/index.php` | phpMyAdmin Reachable |
| 374 | medium | `exposure:/pma/` | `/pma/` | phpMyAdmin (pma) Reachable |
| 375 | medium | `exposure:/server-info` | `/server-info` | Apache server-info Exposed |
| 376 | medium | `exposure:/server-status` | `/server-status` | Apache server-status Exposed |
| 377 | medium | `exposure:/support/logs/` | `/support/logs/` | Directory Listing: /support/logs/ |
| 378 | medium | `exposure:/test.php` | `/test.php` | phpinfo (test.php) Exposed |
| 379 | medium | `firebase-config-exposure` | `/public/config.js` | Firebase Configuration File - Detect |
| 380 | medium | `flow-config-exposure` | `/.flowconfig` | Flow Configuration - Exposure |
| 381 | medium | `forgejo-repo-exposure` | `/explore/repos` | Forgejo Repositories - Exposure |
| 382 | medium | `gcloud-access-token` | `/access_tokens.db` | Google Cloud Access Token |
| 383 | medium | `gcloud-credentials` | `/credentials.db` | Google Cloud Credentials |
| 384 | medium | `generic-php-files` | `/settings.php.bak` | Generic PHP Backup Information Disclosure |
| 385 | medium | `git-config-detect` | `/.git/config` | Git Configuration - Detect |
| 386 | medium | `gitlab-ci-yml` | `/.gitlab-ci.yml` | GitLab CI YAML - Exposure |
| 387 | medium | `google-api-private-key` | `/google-api-private-key.json` | Google Api Private Key |
| 388 | medium | `grafana-loki-api-exposure` | `/loki/api/v1/labels` | Grafana Loki - Unauthenticated API Access |
| 389 | medium | `haproxy-status` | `/haproxy-status` | HAProxy Statistics Page - Detect |
| 390 | medium | `hashicorp-consul-unauth` | `/v1/health/service/consul` | Hashicorp Consul API Unauthenticated |
| 391 | medium | `hazelcast-management-exposure` | `/hazelcast/rest/cluster` | Hazelcast Management Center - Configuration Exposure |
| 392 | medium | `hp-ilo-serial-key-disclosure` | `/xmldata?item=CpqKey` | HP iLO Serial Key - Detect |
| 393 | medium | `hp-laserjet-config` | `/hp/device/this.LCDispatcher?nav=hp.Config` | HP LaserJet Configuration Exposure |
| 394 | medium | `imprivata-installer` | `/wizard/base.php` | Imprivata Appliance Installation Exposure |
| 395 | medium | `info-cgi-env-leak` | `/info.cgi` | info.cgi  Environment Variable - Disclosure |
| 396 | medium | `jboss-seam-debug-page` | `/debug.seam` | Jboss Seam Debug Page Enabled |
| 397 | medium | `jellyfin-public-users-exposure` | `/Users/Public` | Jellyfin Public Users - Exposure |
| 398 | medium | `jenkins-openuser-register` | `/signup` | Jenkins Open User registration |
| 399 | medium | `jenkins-panel` | `/` | Jenkins Dashboard Open Without a Login |
| 400 | medium | `jfrog-artifactory-build-exposure` | `/artifactory/api/build` | JFrog Artifactory Build - Exposure |
| 401 | medium | `joomla-file-listing` | `/libraries/joomla/database/` | Joomla! Database File List |
| 402 | medium | `karma-config-js` | `/.config/karma.conf.js` | Karma Configuration File - Detect |
| 403 | medium | `kubernetes-kustomization-disclosure` | `/kustomization.yml` | Kubernetes Kustomize Configuration - Detect |
| 404 | medium | `kyan-credential-exposure` | `/hosts` | Kyan Credential - Exposure |
| 405 | medium | `laravel-clockwork-exposure` | `/__clockwork` | Laravel Clockwork - Sensitive Information Exposure |
| 406 | medium | `laravel-debug-enabled` | `/_ignition/health-check` | Laravel Debug Enabled |
| 407 | medium | `laravel-debugbar-exposure` | `/_debugbar/open` | Laravel Debugbar - Sensitive Information Exposure |
| 408 | medium | `laravel-horizon-unauth` | `/api/stats` | Laravel Horizon Dashboard - Unauthenticated |
| 409 | medium | `laravel-ignition-log-viewer` | `/_ignition/logs` | Laravel Ignition - Log Viewer Information Disclosure |
| 410 | medium | `laravel-pulse-unauth` | `/pulse` | Laravel Pulse - Unauthenticated Dashboard Access |
| 411 | medium | `laravel-telescope` | `/telescope/requests` | Laravel Telescope Disclosure |
| 412 | medium | `lightstreamer-dashboard-exposure` | `/dashboard/` | Lightstreamer Dashboard Exposure |
| 413 | medium | `mailpit-app-info-disclosure` | `/api/v1/messages` | Mailpit App - Information Disclosure |
| 414 | medium | `mfp-unauth-exposure` | `/eSCL/ScannerCapabilities` | Multi-function Printer - Unauthorized Access |
| 415 | medium | `netalertx-dashboard` | `/devices.php` | NetAlert X Admin Dashboard - Exposed |
| 416 | medium | `nextgen-gallery-pro-error-log` | `/wp-content/debug.log` | WordPress NextGEN Gallery Pro - Error Log Disclosure |
| 417 | medium | `opcache-status-exposure` | `/opcache-status/` | OPcache Status Page - Detect |
| 418 | medium | `opencart-error-log` | `/system/storage/logs/error.log` | OpenCart Error Log Disclosure |
| 419 | medium | `opennms-dashboard-exposure` | `/opennms/index.jsp` | OpenNMS Dashboard - Exposure Detection |
| 420 | medium | `oracle-cgi-printenv` | `/cgi-bin/printenv` | Oracle CGI printenv - Information Disclosure |
| 421 | medium | `oracle-ebs-sqllog-exposure` | `/html/bin/sqlnet.log` | Oracle EBS SQL Log - Exposure |
| 422 | medium | `perfsonar-toolkit` | `/toolkit/` | perfSONAR Toolkit - Exposure |
| 423 | medium | `pghero-dashboard-exposure` | `/connections` | PgHero Dashboard Exposure Panel - Detect |
| 424 | medium | `phinx-config` | `/phinx.yml` | Phinx Configuration Exposure |
| 425 | medium | `php-eol-runtime` | `/` | End-of-Life PHP Runtime (no security updates) |
| 426 | medium | `php-user-ini-disclosure` | `/user.ini` | Php User.ini Disclosure |
| 427 | medium | `phpinfo` | `/phpinfo.php` | phpinfo() Exposed |
| 428 | medium | `phpmyadmin` | `/phpmyadmin/` | phpMyAdmin Reachable |
| 429 | medium | `plesk-stat` | `/plesk-stat/` | Webalizer Log Analyzer Configuration - Detect |
| 430 | medium | `prisma-schema-exposure` | `/schema.prisma` | Exposed Prisma Database Schema - Exposure |
| 431 | medium | `prometheus-metrics` | `/metrics` | Prometheus Metrics Exposed |
| 432 | medium | `prometheus-metrics-detect` | `/metrics` | Prometheus Metrics - Detect |
| 433 | medium | `prometheus-promtail` | `/service-discovery` | Prometheus Promtail - Exposure |
| 434 | medium | `putty-private-key-disclosure` | `/my.ppk` | Putty Private Key Disclosure |
| 435 | medium | `pyramid-debug-toolbar` | `/_debug_toolbar/` | Pyramid Debug Toolbar |
| 436 | medium | `rails-secret-token-disclosure` | `/config/initializers/secret_token.rb` | Ruby on Rails Secret Token Disclosure |
| 437 | medium | `rc-paloalto-mgmt` | `/php/login.php` | PAN-OS Management Login Reachable |
| 438 | medium | `redis-config` | `/redis.conf` | Redis Configuration File - Detect |
| 439 | medium | `redmine-issues-exposure` | `/issues.json` | Redmine Issues - Exposure |
| 440 | medium | `redpanda-console` | `/overview` | Redpanda Console - Exposure |
| 441 | medium | `secret-token-rb` | `/secret_token.rb` | Secret Token Ruby - File Disclosure |
| 442 | medium | `sensitive-storage-data-expose` | `/storage/` | Sensitive Storage Data - Detect |
| 443 | medium | `service-account-credentials` | `/assets/other/service-account-credentials.json` | Service Account Credentials File Disclosure |
| 444 | medium | `slurm-hpc-dashboard` | `/slurm/` | Slurm HPC Dashboard - Detect |
| 445 | medium | `sonarqube-projects-disclosure` | `/api/components/search_projects` | SonarQube - Information Disclosure |
| 446 | medium | `sound4-directory-listing` | `/log/` | SOUND4 Impact/Pulse/First/Eco <=2.x - Information Disclosure |
| 447 | medium | `springboot-gateway` | `/gateway/routes` | Detect Spring Gateway Actuator |
| 448 | medium | `ssh-authorized-keys` | `/.ssh/authorized_keys` | SSH Authorized Keys File - Detect |
| 449 | medium | `svn-wc-db` | `/.svn/wc.db` | SVN wc.db File Exposure |
| 450 | medium | `tcpconfig` | `/tcpconfig.html` | Rockwell Automation TCP/IP Configuration Information - Detect |
| 451 | medium | `teampass-ldap` | `/files/ldap.debug.txt` | Teampass LDAP Debug Config - Detect |
| 452 | medium | `teslamate-unauth-access` | `/settings` | TeslaMate - Unauthenticated Access |
| 453 | medium | `tpl-wp-plugin-all-in-one-seo-pack` | `/wp-content/plugins/all-in-one-seo-pack/readme.txt` | All in One SEO <version>: vulnerable version |
| 454 | medium | `tpl-wp-plugin-contact-form-7` | `/wp-content/plugins/contact-form-7/readme.txt` | Contact Form 7 <version>: vulnerable version |
| 455 | medium | `tpl-wp-plugin-the-events-calendar` | `/wp-content/plugins/the-events-calendar/readme.txt` | The Events Calendar <version>: vulnerable version |
| 456 | medium | `traefik-dashboard` | `/dashboard/` | Traefik Dashboard Exposed |
| 457 | medium | `transmission-dashboard` | `/transmission/web/` | Transmission Dashboard - Detect |
| 458 | medium | `unauth-fastvue-dashboard` | `/dashboard.aspx` | Fastvue Dashboard Panel - Unauthenticated Detect |
| 459 | medium | `unauthenticated-duplicator-disclosure` | `/wp-content/backups-dup-lite/tmp/` | WordPress Duplicator Plugin - Information disclosure |
| 460 | medium | `untangle-admin-setup` | `/setup/setup.do` | Untangle Exposed Admin Signup |
| 461 | medium | `vbulletin2shell-patchlevel` | `/` | vBulletin 6.2.2 to 6.2.4: Patch Level not visible (vBulletin2Shell) |
| 462 | medium | `vercel-source-exposure` | `/_src` | Vercel Source Code Exposure |
| 463 | medium | `wordfence-config-disclosure` | `/wp-content/wflogs/config.php` | WordPress Wordfence - Configuration File Disclosure |
| 464 | medium | `wordfence-rules-disclosure` | `/wp-content/wflogs/rules.php` | WordPress Wordfence - Rules File Disclosure |
| 465 | medium | `xprober-service` | `/xprober.php` | X Prober Server - Information Disclosure |
| 466 | medium | `zabbix-dashboards-access` | `/zabbix/zabbix.php?action=dashboard.list` | zabbix-dashboards-access |
| 467 | medium | `zen-cart-log-exposure` | `/logs/` | Zen Cart Log File Exposure |
| 468 | low | `3cx-config` | `/SetupConfig.xml` | 3CX Config - File Disclosure |
| 469 | low | `aem-osgi-bundles` | `/bin.tidy.infinity.json` | Adobe AEM Installed OSGI Bundles |
| 470 | low | `airflow-debug` | `/admin/airflow/login` | Airflow Debug Trace |
| 471 | low | `codeception-config` | `/codeception.yml` | Codeception YAML Configuration File - Detect |
| 472 | low | `database-credentials` | `/database_credentials.inc` | Database Credentials File Exposure |
| 473 | low | `debug-vars` | `/debug/vars` | Golang Expvar - Detect |
| 474 | low | `dlink-unauth-cgi-script` | `/cgi-bin/info.cgi` | D-Link DNS Series  CGI Script - Unauthenticated |
| 475 | low | `domcfg-page` | `/domcfg.nsf` | Lotus Domino Configuration Page |
| 476 | low | `drupal-directory-listing` | `/sites/` | Drupal Directory Listing |
| 477 | low | `ds-store` | `/.DS_Store` | .DS_Store Exposed |
| 478 | low | `editor-exposure` | `/.editorconfig` | Editor Configuration File - Detect |
| 479 | low | `elasticsearch-detect` | `/_cluster/health?pretty` | ElasticSearch Information Disclosure |
| 480 | low | `exposed-bitkeeper` | `/BitKeeper/etc/config` | BitKeeper Configuration - Detect |
| 481 | low | `exposure:/.circleci/config.yml` | `/.circleci/config.yml` | CircleCI Config Exposed |
| 482 | low | `exposure:/.DS_Store` | `/.DS_Store` | .DS_Store (macOS) Exposed |
| 483 | low | `exposure:/.github/workflows/` | `/.github/workflows/` | GitHub Actions Workflows Listing |
| 484 | low | `exposure:/.gitlab-ci.yml` | `/.gitlab-ci.yml` | GitLab CI Config Exposed |
| 485 | low | `exposure:/.htaccess` | `/.htaccess` | .htaccess Exposed |
| 486 | low | `exposure:/.travis.yml` | `/.travis.yml` | Travis CI Config Exposed |
| 487 | low | `exposure:/_/metrics` | `/_/metrics` | Metrics Endpoint Exposed |
| 488 | low | `exposure:/actuator` | `/actuator` | Spring Actuator Index Exposed |
| 489 | low | `exposure:/actuator/beans` | `/actuator/beans` | Spring Actuator /beans |
| 490 | low | `exposure:/actuator/mappings` | `/actuator/mappings` | Spring Actuator /mappings |
| 491 | low | `exposure:/actuator/metrics` | `/actuator/metrics` | Spring Actuator /metrics |
| 492 | low | `exposure:/ansible.cfg` | `/ansible.cfg` | Ansible Config Exposed |
| 493 | low | `exposure:/api-docs` | `/api-docs` | OpenAPI Docs Exposed |
| 494 | low | `exposure:/api-docs.json` | `/api-docs.json` | OpenAPI JSON Exposed |
| 495 | low | `exposure:/api-docs/` | `/api-docs/` | Swagger UI Exposed |
| 496 | low | `exposure:/clientaccesspolicy.xml` | `/clientaccesspolicy.xml` | Silverlight Policy Allows Every Site |
| 497 | low | `exposure:/composer.json` | `/composer.json` | composer.json Exposed |
| 498 | low | `exposure:/crossdomain.xml` | `/crossdomain.xml` | crossdomain.xml Allows Every Site |
| 499 | low | `exposure:/Dockerfile` | `/Dockerfile` | Dockerfile Exposed |
| 500 | low | `exposure:/files/` | `/files/` | Directory Listing: /files/ |
| 501 | low | `exposure:/Gemfile` | `/Gemfile` | Gemfile Exposed |
| 502 | low | `exposure:/graphiql` | `/graphiql` | GraphiQL IDE Exposed |
| 503 | low | `exposure:/Jenkinsfile` | `/Jenkinsfile` | Jenkinsfile Exposed |
| 504 | low | `exposure:/management` | `/management` | Spring /management Index Exposed |
| 505 | low | `exposure:/management/beans` | `/management/beans` | Spring /management/beans |
| 506 | low | `exposure:/management/info` | `/management/info` | Spring /management/info (build, git, profiles) |
| 507 | low | `exposure:/management/jhimetrics` | `/management/jhimetrics` | JHipster /management/jhimetrics |
| 508 | low | `exposure:/management/loggers` | `/management/loggers` | Spring /management/loggers |
| 509 | low | `exposure:/management/mappings` | `/management/mappings` | Spring /management/mappings |
| 510 | low | `exposure:/management/metrics` | `/management/metrics` | Spring /management/metrics |
| 511 | low | `exposure:/openapi.json` | `/openapi.json` | OpenAPI Spec Exposed |
| 512 | low | `exposure:/openapi.yaml` | `/openapi.yaml` | OpenAPI YAML Exposed |
| 513 | low | `exposure:/package.json` | `/package.json` | package.json Exposed |
| 514 | low | `exposure:/playground` | `/playground` | GraphQL Playground Exposed |
| 515 | low | `exposure:/requirements.txt` | `/requirements.txt` | requirements.txt Exposed |
| 516 | low | `exposure:/swagger-ui.html` | `/swagger-ui.html` | Swagger UI Exposed |
| 517 | low | `exposure:/swagger-ui/` | `/swagger-ui/` | Swagger UI (alt) Exposed |
| 518 | low | `exposure:/swagger.json` | `/swagger.json` | Swagger JSON Exposed |
| 519 | low | `exposure:/swagger.yaml` | `/swagger.yaml` | Swagger YAML Exposed |
| 520 | low | `exposure:/uploads/` | `/uploads/` | Directory Listing: /uploads/ |
| 521 | low | `exposure:/wp-content/uploads/` | `/wp-content/uploads/` | WordPress Uploads Directory Listing |
| 522 | low | `exposure:/wp-json/wp/v2/users` | `/wp-json/wp/v2/users` | WordPress Usernames via REST API |
| 523 | low | `firebase-debug-log` | `/firebase-debug.log` | Firebase Debug Log File Exposure |
| 524 | low | `firebase-detect` | `/.settings/rules.json?auth=FIREBASE_SECRET` | firebase detect |
| 525 | low | `go-pprof-debug` | `/debug/pprof/heap?debug=1` | Go pprof Debug Page |
| 526 | low | `graphql-introspection` | `/graphql?query=%7B__schema%7BqueryType%7Bname%7D%7D%7D` | GraphQL Introspection Enabled |
| 527 | low | `imageresizer-debug-exposure` | `/resizer.debug.ashx` | ImageResizer Debug - Information Exposure |
| 528 | low | `intelbras-dvr-unauth` | `/cap.js` | Intelbras DVR - Unrestricted Access |
| 529 | low | `javascript-env` | `/env.js` | JavaScript Environment Configuration - Detect |
| 530 | low | `jfrog-artifactory-exposure` | `/artifactory/api/repositories` | JFrog Artifactory Artifacts Exposure |
| 531 | low | `joomla-config-dist-file` | `/configuration.php-dist` | Joomla! Configuration File - Detect |
| 532 | low | `keycloak-admin-console-config` | `/admin/master/console/config` | Keycloak Admin Console Configuration Disclosure |
| 533 | low | `librechat-config-exposure` | `/api/config` | librechat - Config Exposure |
| 534 | low | `ms-front-page-misconfig` | `/_vti_inf.html` | Microsoft FrontPage Configuration - Exposure |
| 535 | low | `npm-debug-log` | `/npm-debug.log` | NPM Debug Log Disclosure |
| 536 | low | `oauth-credentials-json` | `/oauth-credentials.json` | Oauth Credentials Json |
| 537 | low | `openstack-config` | `/info` | Openstack - Infomation Disclosure |
| 538 | low | `platformio-ini` | `/platformio.ini` | Platformio Config File Disclosure |
| 539 | low | `prometheus-log` | `/prometheus` | Exposed Prometheus |
| 540 | low | `protractor-config` | `/protractor.conf.js` | Protractor Configuration Exposure |
| 541 | low | `psalm-config` | `/psalm.xml` | Psalm Configuration Exposure - Detect |
| 542 | low | `python-setup-config` | `/setup.py` | Python Setup Configuration - Exposure |
| 543 | low | `rabbitmq-mgmt` | `/api/overview` | RabbitMQ Management Reachable |
| 544 | low | `rc-aem-login` | `/libs/granite/core/content/login.html` | Adobe Experience Manager Login Reachable |
| 545 | low | `rc-cpanel-2087` | `/login/` (port 2087) | WHM Login Reachable |
| 546 | low | `rc-fortiweb-login` | `/login` | FortiWeb Management Login Reachable |
| 547 | low | `rc-langflow-version` | `/api/v1/version` | Langflow Reachable (<version>) |
| 548 | low | `rc-oracle-ebs` | `/OA_HTML/AppsLogin` | Oracle E-Business Suite Login Reachable |
| 549 | low | `rc-oracle-ebs-local` | `/OA_HTML/AppsLocalLogin.jsp` | Oracle E-Business Suite Login Reachable |
| 550 | low | `rc-php-cgi-windows` | `/` | PHP <version> on Windows Below the CVE-2024-4577 Fix |
| 551 | low | `rc-tomcat` | `/docs/` | Apache Tomcat <version> Below the CVE-2025-24813 Fix |
| 552 | low | `ruijie-phpinfo` | `/tool/view/phpinfo.view.php` | Ruijie Phpinfo Configuration - Detect |
| 553 | low | `shell-history` | `/.bash_history` | Shell History |
| 554 | low | `sitecore-debug-page` | `/sitecore/'` | SiteCore Debug Page |
| 555 | low | `sonarqube-public-projects` | `/api/components/suggestions?recentlyBrowsed=` | Sonarqube with public projects |
| 556 | low | `springboot-autoconfig` | `/autoconfig` | Detect Springboot autoconfig Actuator |
| 557 | low | `springboot-beans` | `/beans` | Detect Springboot Beans Actuator |
| 558 | low | `springboot-caches` | `/caches` | Springboot Actuator Caches |
| 559 | low | `springboot-conditions` | `/conditions` | Detect Springboot Conditions Actuator |
| 560 | low | `springboot-configprops` | `/configprops` | Detect Springboot Configprops Actuator |
| 561 | low | `springboot-dump` | `/dump` | Detect Springboot Dump Actuator |
| 562 | low | `springboot-env` | `/env` | Springboot Env Actuator - Detect |
| 563 | low | `springboot-features` | `/features` | Detects Springboot Features Actuator |
| 564 | low | `springboot-flyway` | `/flyway` | Springboot Flyway API |
| 565 | low | `springboot-httpexchanges` | `/httpexchanges` | Detects Springboot HTTP Exchanges Actuator |
| 566 | low | `springboot-httptrace` | `/httptrace` | Detect Springboot httptrace |
| 567 | low | `springboot-integrationgraph` | `/integrationgraph` | Springboot Actuator integrationgraph |
| 568 | low | `springboot-jolokia` | `/jolokia` | Detects Springboot Jolokia Actuator |
| 569 | low | `springboot-liquidbase` | `/liquibase` | Springboot Liquidbase API |
| 570 | low | `springboot-logfile` | `/logfile` | Detects Springboot Logfile Actuator |
| 571 | low | `springboot-loggers` | `/loggers` | Springboot Loggers - Exposure |
| 572 | low | `springboot-sbom` | `/sbom` | Spring Boot Actuator SBOM - Exposure |
| 573 | low | `springboot-startup` | `/startup` | Springboot Actuator startup |
| 574 | low | `springboot-threaddump` | `/threaddump` | Detect Springboot Thread Dump page |
| 575 | low | `swagger-spec` | `/swagger.json` | Swagger/OpenAPI Spec Exposed |
| 576 | low | `token-json` | `/token.json` | Token Json File Disclosure |
| 577 | low | `tomcat-cookie-exposed` | `/examples/servlets/servlet/CookieExample` | Tomcat Cookie Exposed |
| 578 | low | `tpl-clickjacking` | `/` | Clickjacking: No X-Frame-Options |
| 579 | low | `tpl-cors-reflect` | `/api/` | CORS Repeats Any Origin (no credentials) |
| 580 | low | `tpl-cors-wildcard-creds` | `/api/` | CORS Wildcard With Credentials |
| 581 | low | `tpl-host-header-injection` | `/` | Host Header Used in Links |
| 582 | low | `tpl-http-trace` | `/` | HTTP TRACE Method Enabled |
| 583 | low | `tpl-spring-info` | `/info` | Spring Boot /info Exposed (v<version>) |
| 584 | low | `umbraco-miniprofiler-exposure` | `/mini-profiler-resources/results` | Umbraco Mini Profiler - Exposure |
| 585 | low | `unauthenticated-nginx-dashboard` | `/dashboard.html` | Nginx Dashboard |
| 586 | low | `victoriametrics-vmagent-api-exposure` | `/api/v1/targets` | VictoriaMetrics vmagent - Unauthenticated Targets Exposure |
| 587 | low | `vscode-mcp-json` | `/mcp.json` | Visual Studio Code MCP Configuration ("mcp.json") Exposure |
| 588 | low | `wordpress-wp-env-exposure` | `/.wp-env.json` | WordPress Configuration wp-env - Exposure |
| 589 | low | `wp-user-enum` | `/wp-json/wp/v2/users` | WordPress User Enumeration |
| 590 | low | `yii-debugger` | `/debug/default/view.html` | View Yii Debugger Information |
| 591 | info | `exposure:/.env.example` | `/.env.example` | .env.example (template, usually no real values) |
| 592 | info | `exposure:/.gitignore` | `/.gitignore` | .gitignore Exposed |
| 593 | info | `exposure:/actuator/health` | `/actuator/health` | Spring Actuator /health |
| 594 | info | `exposure:/admin/` | `/admin/` | Admin Login Page |
| 595 | info | `exposure:/admin/login` | `/admin/login` | Admin Login Page |
| 596 | info | `exposure:/administrator/` | `/administrator/` | Administrator Login Page |
| 597 | info | `exposure:/CHANGELOG.md` | `/CHANGELOG.md` | Changelog Exposed (version leak) |
| 598 | info | `exposure:/firebase.json` | `/firebase.json` | Firebase Hosting Config Exposed |
| 599 | info | `exposure:/grafana/login` | `/grafana/login` | Grafana Login Page |
| 600 | info | `exposure:/jenkins/login` | `/jenkins/login` | Jenkins Login Page |
| 601 | info | `exposure:/kibana/` | `/kibana/` | Kibana Reachable |
| 602 | info | `exposure:/management/health` | `/management/health` | Spring /management/health |
| 603 | info | `exposure:/readme.html` | `/readme.html` | WordPress readme.html Present |
| 604 | info | `grafana-panel` | `/login` | Grafana Login Page |
| 605 | info | `kibana-panel` | `/app/kibana` | Kibana Dashboard Exposed |
| 606 | info | `rc-cpanel-2083` | `/login/` (port 2083) | cPanel Login Reachable |
| 607 | info | `rc-craftcms` | `/` | Craft CMS Detected |
| 608 | info | `rc-crushftp` | `/WebInterface/login.html` | CrushFTP Web Interface Reachable |
| 609 | info | `rc-fortinet` | `/remote/login` | Fortinet SSL-VPN Portal Reachable |
| 610 | info | `rc-grafana-version` | `/api/health` | Grafana Detected (<version>) |
| 611 | info | `rc-ivanti-epmm` | `/mifs/login.jsp` | Ivanti EPMM (MobileIron) Reachable |
| 612 | info | `rc-ivanti-ics` | `/dana-na/auth/url_default/welcome.cgi` | Ivanti Connect Secure Reachable |
| 613 | info | `rc-jenkins-version-home` | `/` | Jenkins Detected (<version>) |
| 614 | info | `rc-jenkins-version-login` | `/login` | Jenkins Detected (<version>) |
| 615 | info | `rc-paloalto-gp` | `/global-protect/login.esp` | GlobalProtect Portal Reachable |
| 616 | info | `rc-roundcube-home` | `/` | Roundcube Webmail Detected |
| 617 | info | `rc-tomcat-docs` | `/docs/` | Apache Tomcat Docs Reachable |
| 618 | info | `rc-wazuh` | `/app/login` | Wazuh Dashboard Login Reachable |
| 619 | info | `sonarqube` | `/api/system/status` | SonarQube Detected |
| 620 | info | `tpl-confluence-26084` | `/login.action` | Confluence Login Page (<version>) |
| 621 | info | `tpl-drupal-changelog` | `/CHANGELOG.txt` | Drupal <version> Changelog Exposed |
| 622 | info | `tpl-drupal-core-changelog` | `/core/CHANGELOG.txt` | Drupal <version> Core Changelog |
| 623 | info | `tpl-joomla-lang` | `/language/en-GB/en-GB.xml` | Joomla <version> Version Exposed |
| 624 | info | `tpl-joomla-manifest` | `/administrator/manifests/files/joomla.xml` | Joomla <version> Version Exposed |
| 625 | info | `tpl-log4j-java` | `/` | Java Application Server in Use |
| 626 | info | `tpl-magento-release-notes` | `/RELEASE_NOTES.txt` | Magento Release Notes Exposed |
| 627 | info | `tpl-magento-version` | `/magento_version` | Magento Version Exposed |
| 628 | info | `tpl-wp-feed-version` | `/feed/` | WordPress <version> Detected |
| 629 | info | `tpl-wp-plugin-all-in-one-seo-pack-index` | `/wp-content/plugins/all-in-one-seo-pack/` | All in One SEO Plugin Directory Listing |
| 630 | info | `tpl-wp-plugin-all-in-one-seo-pack-installed` | `/wp-content/plugins/all-in-one-seo-pack/readme.txt` | All in One SEO Plugin Installed (<version>) |
| 631 | info | `tpl-wp-plugin-backup-backup-index` | `/wp-content/plugins/backup-backup/` | Backup Migration Plugin Directory Listing |
| 632 | info | `tpl-wp-plugin-backup-backup-installed` | `/wp-content/plugins/backup-backup/readme.txt` | Backup Migration Plugin Installed (<version>) |
| 633 | info | `tpl-wp-plugin-contact-form-7-index` | `/wp-content/plugins/contact-form-7/` | Contact Form 7 Plugin Directory Listing |
| 634 | info | `tpl-wp-plugin-contact-form-7-installed` | `/wp-content/plugins/contact-form-7/readme.txt` | Contact Form 7 Plugin Installed (<version>) |
| 635 | info | `tpl-wp-plugin-duplicator-index` | `/wp-content/plugins/duplicator/` | Duplicator Plugin Directory Listing |
| 636 | info | `tpl-wp-plugin-duplicator-installed` | `/wp-content/plugins/duplicator/readme.txt` | Duplicator Plugin Installed (<version>) |
| 637 | info | `tpl-wp-plugin-elementor-index` | `/wp-content/plugins/elementor/` | Elementor Plugin Directory Listing |
| 638 | info | `tpl-wp-plugin-elementor-installed` | `/wp-content/plugins/elementor/readme.txt` | Elementor Plugin Installed (<version>) |
| 639 | info | `tpl-wp-plugin-gravityforms-index` | `/wp-content/plugins/gravityforms/` | Gravity Forms Plugin Directory Listing |
| 640 | info | `tpl-wp-plugin-gravityforms-installed` | `/wp-content/plugins/gravityforms/readme.txt` | Gravity Forms Plugin Installed (<version>) |
| 641 | info | `tpl-wp-plugin-litespeed-cache-index` | `/wp-content/plugins/litespeed-cache/` | LiteSpeed Cache Plugin Directory Listing |
| 642 | info | `tpl-wp-plugin-litespeed-cache-installed` | `/wp-content/plugins/litespeed-cache/readme.txt` | LiteSpeed Cache Plugin Installed (<version>) |
| 643 | info | `tpl-wp-plugin-really-simple-ssl-index` | `/wp-content/plugins/really-simple-ssl/` | Really Simple Security Plugin Directory Listing |
| 644 | info | `tpl-wp-plugin-really-simple-ssl-installed` | `/wp-content/plugins/really-simple-ssl/readme.txt` | Really Simple Security Plugin Installed (<version>) |
| 645 | info | `tpl-wp-plugin-revslider-index` | `/wp-content/plugins/revslider/` | Slider Revolution Plugin Directory Listing |
| 646 | info | `tpl-wp-plugin-revslider-installed` | `/wp-content/plugins/revslider/readme.txt` | Slider Revolution Plugin Installed (<version>) |
| 647 | info | `tpl-wp-plugin-the-events-calendar-index` | `/wp-content/plugins/the-events-calendar/` | The Events Calendar Plugin Directory Listing |
| 648 | info | `tpl-wp-plugin-the-events-calendar-installed` | `/wp-content/plugins/the-events-calendar/readme.txt` | The Events Calendar Plugin Installed (<version>) |
| 649 | info | `tpl-wp-plugin-woocommerce-index` | `/wp-content/plugins/woocommerce/` | WooCommerce Plugin Directory Listing |
| 650 | info | `tpl-wp-plugin-woocommerce-installed` | `/wp-content/plugins/woocommerce/readme.txt` | WooCommerce Plugin Installed (<version>) |
| 651 | info | `tpl-wp-plugin-wp-automatic-index` | `/wp-content/plugins/wp-automatic/` | WP Automatic Plugin Directory Listing |
| 652 | info | `tpl-wp-plugin-wp-automatic-installed` | `/wp-content/plugins/wp-automatic/readme.txt` | WP Automatic Plugin Installed (<version>) |
| 653 | info | `tpl-wp-plugin-wp-file-manager-index` | `/wp-content/plugins/wp-file-manager/` | WP File Manager Plugin Directory Listing |
| 654 | info | `tpl-wp-plugin-wp-file-manager-installed` | `/wp-content/plugins/wp-file-manager/readme.txt` | WP File Manager Plugin Installed (<version>) |
| 655 | info | `tpl-wp-plugin-wpforms-lite-index` | `/wp-content/plugins/wpforms-lite/` | WPForms Plugin Directory Listing |
| 656 | info | `tpl-wp-plugin-wpforms-lite-installed` | `/wp-content/plugins/wpforms-lite/readme.txt` | WPForms Plugin Installed (<version>) |
| 657 | info | `tpl-wp-readme-version` | `/readme.html` | WordPress <version> Version Leak |
