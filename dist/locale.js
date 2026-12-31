'use strict';
// Trusted interface labels only. Device names, event evidence and audit content remain unchanged.
window.VigilynLocale=(()=>{
 const languages=[['de','🇦🇹','Deutsch'],['en','🇬🇧','English'],['es','🇪🇸','Español'],['fr','🇫🇷','Français'],['tr','🇹🇷','Türkçe'],['ru','🇷🇺','Русский'],['sr','🇷🇸','Srpski']];
 const defaults={language:'de',country:'AT',timezone:'Europe/Vienna',date_style:'short',hour_cycle:'h23'};
 const countries=['AT','DE','CH','GB','US','ES','FR','TR','RU','RS','BE','CA','AU','IE','MX','AR','BA','ME'];
 let region={...defaults},personal='';
 try{personal=localStorage.getItem('vigilyn-language')||''}catch{}
 if(!languages.some(x=>x[0]===personal))personal='';
 const glossary=new Map();
 function add(rows){for(const line of rows.trim().split('\n')){const a=line.split('|');if(a.length===7)glossary.set(a[0],a.slice(1));}}
 add(`Übersicht|Overview|Resumen|Vue d’ensemble|Genel bakış|Обзор|Pregled
Vorfälle|Incidents|Incidentes|Incidents|Olaylar|Инциденты|Incidenti
Geräte|Devices|Dispositivos|Appareils|Cihazlar|Устройства|Uređaji
Ereignisse|Events|Eventos|Événements|Olay kayıtları|События|Događaji
Standorte & Zonen|Sites & zones|Sedes y zonas|Sites et zones|Konumlar ve bölgeler|Объекты и зоны|Lokacije i zone
Benutzer & Rechte|Users & permissions|Usuarios y permisos|Utilisateurs et droits|Kullanıcılar ve izinler|Пользователи и права|Korisnici i dozvole
Erkennungsregeln|Detection rules|Reglas de detección|Règles de détection|Algılama kuralları|Правила обнаружения|Pravila detekcije
Datenquellen|Data sources|Fuentes de datos|Sources de données|Veri kaynakları|Источники данных|Izvori podataka
Einstellungen|Settings|Ajustes|Paramètres|Ayarlar|Настройки|Podešavanja
SICHERHEIT|SECURITY|SEGURIDAD|SÉCURITÉ|GÜVENLİK|БЕЗОПАСНОСТЬ|BEZBEDNOST
VERWALTUNG|ADMINISTRATION|ADMINISTRACIÓN|ADMINISTRATION|YÖNETİM|АДМИНИСТРИРОВАНИЕ|ADMINISTRACIJA
Erkennung bereit|Detection ready|Detección lista|Détection prête|Algılama hazır|Обнаружение готово|Detekcija spremna
Regeln & Musteranalyse|Rules & pattern analysis|Reglas y análisis de patrones|Règles et analyse des motifs|Kurallar ve örüntü analizi|Правила и анализ шаблонов|Pravila i analiza obrazaca
Anmeldung|Sign in|Inicio de sesión|Connexion|Oturum açma|Вход|Prijava
ANMELDUNG|SIGN IN|INICIAR SESIÓN|CONNEXION|GİRİŞ|ВХОД|PRIJAVA
Bei Vigilyn anmelden|Sign in to Vigilyn|Iniciar sesión en Vigilyn|Se connecter à Vigilyn|Vigilyn’e giriş yap|Войти в Vigilyn|Prijavite se u Vigilyn
Anmelden|Sign in|Iniciar sesión|Se connecter|Oturum aç|Войти|Prijavi se
Abmelden|Sign out|Cerrar sesión|Se déconnecter|Oturumu kapat|Выйти|Odjavi se
Anmeldename|Username|Usuario|Identifiant|Kullanıcı adı|Имя пользователя|Korisničko ime
Kennwort|Password|Contraseña|Mot de passe|Parola|Пароль|Lozinka
Kennwort (mind. 15 Zeichen)|Password (min. 15 characters)|Contraseña (mín. 15 caracteres)|Mot de passe (15 caractères min.)|Parola (en az 15 karakter)|Пароль (мин. 15 символов)|Lozinka (najmanje 15 znakova)
Kennwort bestätigen|Confirm password|Confirmar contraseña|Confirmer le mot de passe|Parolayı doğrula|Подтвердите пароль|Potvrdite lozinku
Kennwort ändern|Change password|Cambiar contraseña|Changer le mot de passe|Parolayı değiştir|Изменить пароль|Promeni lozinku
Aktuelles Kennwort|Current password|Contraseña actual|Mot de passe actuel|Mevcut parola|Текущий пароль|Trenutna lozinka
Neues Kennwort|New password|Nueva contraseña|Nouveau mot de passe|Yeni parola|Новый пароль|Nova lozinka
Neues Kennwort bestätigen|Confirm new password|Confirmar nueva contraseña|Confirmer le nouveau mot de passe|Yeni parolayı doğrula|Подтвердите новый пароль|Potvrdi novu lozinku
Startkennwort ändern|Change temporary password|Cambiar contraseña temporal|Changer le mot de passe temporaire|Geçici parolayı değiştir|Изменить временный пароль|Promeni privremenu lozinku
Administratorkonto einrichten|Set up administrator account|Configurar cuenta de administrador|Configurer le compte administrateur|Yönetici hesabını kur|Настроить учётную запись администратора|Podesi administratorski nalog
Vorschau einrichten|Set up preview|Configurar vista previa|Configurer l’aperçu|Önizlemeyi kur|Настроить предварительную версию|Podesi pregled
Gib deinen Anmeldenamen und dein Kennwort ein.|Enter your username and password.|Introduce tu usuario y contraseña.|Saisissez votre identifiant et votre mot de passe.|Kullanıcı adını ve parolanı gir.|Введите имя пользователя и пароль.|Unesite korisničko ime i lozinku.
Konto einrichten|Set up account|Configurar cuenta|Configurer le compte|Hesabı kur|Настроить учётную запись|Podesi nalog
Admin-Schlüssel|Admin key|Clave de administrador|Clé administrateur|Yönetici anahtarı|Ключ администратора|Administratorski ključ
Einmalige Einrichtung mit dem Admin-Schlüssel deiner Installation.|One-time setup using your installation’s admin key.|Configuración única con la clave administrativa de tu instalación.|Configuration unique avec la clé administrateur de votre installation.|Kurulum yönetici anahtarıyla tek seferlik kurulum.|Однократная настройка с ключом администратора установки.|Jednokratno podešavanje administratorskim ključem instalacije.
Ersteinrichtung|Initial setup|Configuración inicial|Configuration initiale|İlk kurulum|Первоначальная настройка|Početno podešavanje
Zur Anmeldung|Back to sign in|Volver al inicio de sesión|Retour à la connexion|Girişe dön|Вернуться ко входу|Nazad na prijavu
Kennwort speichern & anmelden|Save password & sign in|Guardar contraseña e iniciar sesión|Enregistrer et se connecter|Parolayı kaydet ve giriş yap|Сохранить пароль и войти|Sačuvaj lozinku i prijavi se
Bitte lege jetzt dein persönliches Kennwort fest.|Set your personal password now.|Establece tu contraseña personal.|Définissez votre mot de passe personnel.|Kişisel parolanı belirle.|Установите личный пароль.|Postavite ličnu lozinku.
Mindestens 15 Zeichen. Verwende ein einzigartiges Kennwort.|At least 15 characters. Use a unique password.|Al menos 15 caracteres. Usa una contraseña única.|Au moins 15 caractères. Utilisez un mot de passe unique.|En az 15 karakter. Benzersiz bir parola kullan.|Не менее 15 символов. Используйте уникальный пароль.|Najmanje 15 znakova. Koristite jedinstvenu lozinku.
Hauptadministrator|Global administrator|Administrador global|Administrateur global|Genel yönetici|Глобальный администратор|Globalni administrator
Persönliches Konto|Personal account|Cuenta personal|Compte personnel|Kişisel hesap|Личная учётная запись|Lični nalog
Mein Design|My theme|Mi tema|Mon thème|Temam|Моя тема|Moja tema
Design für alle|Theme for everyone|Tema para todos|Thème pour tous|Herkes için tema|Тема для всех|Tema za sve
Dunkel|Dark|Oscuro|Sombre|Koyu|Тёмная|Tamna
Hell|Light|Claro|Clair|Açık|Светлая|Svetla
Geräteeinstellung|Device preference|Preferencia del dispositivo|Préférence de l’appareil|Cihaz tercihi|Настройка устройства|Podešavanje uređaja
Organisationsstandard|Organization default|Predeterminado de la organización|Par défaut de l’organisation|Kuruluş varsayılanı|По умолчанию организации|Podrazumevano za organizaciju
Speichern|Save|Guardar|Enregistrer|Kaydet|Сохранить|Sačuvaj
Abbrechen|Cancel|Cancelar|Annuler|İptal|Отмена|Otkaži
Schließen|Close|Cerrar|Fermer|Kapat|Закрыть|Zatvori
Fertig|Done|Listo|Terminé|Tamam|Готово|Gotovo
Weiter|Continue|Continuar|Continuer|Devam et|Продолжить|Nastavi
Zurück|Back|Atrás|Retour|Geri|Назад|Nazad
Aktualisieren|Refresh|Actualizar|Actualiser|Yenile|Обновить|Osveži
Bearbeiten|Edit|Editar|Modifier|Düzenle|Изменить|Izmeni
Deaktivieren|Disable|Desactivar|Désactiver|Devre dışı bırak|Отключить|Onemogući
Aktivieren|Enable|Activar|Activer|Etkinleştir|Включить|Omogući
Daten importieren|Import data|Importar datos|Importer des données|Verileri içe aktar|Импорт данных|Uvezi podatke
Ereignisse importieren|Import events|Importar eventos|Importer des événements|Olayları içe aktar|Импорт событий|Uvezi događaje
Daten analysieren|Analyze data|Analizar datos|Analyser les données|Verileri analiz et|Анализировать данные|Analiziraj podatke
Bericht exportieren|Export report|Exportar informe|Exporter le rapport|Raporu dışa aktar|Экспорт отчёта|Izvezi izveštaj
Geräteübersicht|Device overview|Resumen de dispositivos|Vue des appareils|Cihaz görünümü|Обзор устройств|Pregled uređaja
Gerät hinzufügen|Add device|Añadir dispositivo|Ajouter un appareil|Cihaz ekle|Добавить устройство|Dodaj uređaj
Gerät suchen|Find device|Buscar dispositivo|Rechercher un appareil|Cihaz ara|Поиск устройства|Pronađi uređaj
Gerät|Device|Dispositivo|Appareil|Cihaz|Устройство|Uređaj
Zone|Zone|Zona|Zone|Bölge|Зона|Zona
System|System|Sistema|Système|Sistem|Система|Sistem
Betriebssystem|Operating system|Sistema operativo|Système d’exploitation|İşletim sistemi|Операционная система|Operativni sistem
Status|Status|Estado|Statut|Durum|Статус|Status
Verbindung|Connection|Conexión|Connexion|Bağlantı|Соединение|Veza
Letzter Kontakt|Last contact|Último contacto|Dernier contact|Son iletişim|Последний контакт|Poslednji kontakt
Online|Online|En línea|En ligne|Çevrimiçi|В сети|Na mreži
Offline|Offline|Sin conexión|Hors ligne|Çevrimdışı|Не в сети|Van mreže
Isoliert|Isolated|Aislado|Isolé|Yalıtılmış|Изолирован|Izolovan
Fund|Detection|Detección|Détection|Bulgu|Обнаружение|Nalaz
Fund gemeldet|Detection reported|Detección notificada|Détection signalée|Bulgu bildirildi|Обнаружение зарегистрировано|Nalaz prijavljen
Alle Systeme|All systems|Todos los sistemas|Tous les systèmes|Tüm sistemler|Все системы|Svi sistemi
Alle Status|All statuses|Todos los estados|Tous les statuts|Tüm durumlar|Все статусы|Svi statusi
Sortierung|Sort order|Orden|Tri|Sıralama|Сортировка|Sortiranje
Maßnahmen|Response actions|Medidas|Mesures|Müdahaleler|Меры реагирования|Mere
Verlauf|History|Historial|Historique|Geçmiş|История|Istorija
Systeminventar|System inventory|Inventario del sistema|Inventaire système|Sistem envanteri|Инвентаризация системы|Inventar sistema
Auslastung|Utilization|Utilización|Utilisation|Kullanım|Нагрузка|Opterećenje
Prozesse|Processes|Procesos|Processus|İşlemler|Процессы|Procesi
Dienste|Services|Servicios|Services|Hizmetler|Службы|Servisi
Virenscan|Virus scan|Análisis antivirus|Analyse antivirus|Virüs taraması|Антивирусная проверка|Skeniranje virusa
Virenscan starten|Start virus scan|Iniciar análisis antivirus|Lancer l’analyse antivirus|Virüs taramasını başlat|Запустить проверку|Pokreni skeniranje
Scan abbrechen|Cancel scan|Cancelar análisis|Annuler l’analyse|Taramayı iptal et|Отменить сканирование|Otkaži skeniranje
Netzwerk isolieren|Isolate network|Aislar red|Isoler le réseau|Ağı yalıt|Изолировать сеть|Izoluj mrežu
Isolation aufheben|Release isolation|Levantar aislamiento|Lever l’isolement|Yalıtımı kaldır|Снять изоляцию|Ukini izolaciju
Quarantäne|Quarantine|Cuarentena|Quarantaine|Karantina|Карантин|Karantin
Quarantänisieren|Quarantine|Poner en cuarentena|Mettre en quarantaine|Karantinaya al|Поместить в карантин|Stavi u karantin
Gerät prüfen|Check device|Comprobar dispositivo|Vérifier l’appareil|Cihazı denetle|Проверить устройство|Proveri uređaj
Keine passenden Geräte.|No matching devices.|No hay dispositivos coincidentes.|Aucun appareil correspondant.|Eşleşen cihaz yok.|Нет подходящих устройств.|Nema odgovarajućih uređaja.
Vorfall|Incident|Incidente|Incident|Olay|Инцидент|Incident
Schweregrad|Severity|Gravedad|Gravité|Önem derecesi|Серьёзность|Ozbiljnost
Risiko|Risk|Riesgo|Risque|Risk|Риск|Rizik
Quellen|Sources|Fuentes|Sources|Kaynaklar|Источники|Izvori
Letztes Ereignis|Last event|Último evento|Dernier événement|Son olay|Последнее событие|Poslednji događaj
Keine passenden Vorfälle.|No matching incidents.|No hay incidentes coincidentes.|Aucun incident correspondant.|Eşleşen olay yok.|Нет подходящих инцидентов.|Nema odgovarajućih incidenata.
Ereigniskette|Event timeline|Cronología de eventos|Chronologie des événements|Olay zaman çizelgesi|Хронология событий|Vremenska linija događaja
Vorfallverlauf|Incident timeline|Cronología del incidente|Chronologie de l’incident|Olay geçmişi|Хронология инцидента|Tok incidenta
Alle Quellen|All sources|Todas las fuentes|Toutes les sources|Tüm kaynaklar|Все источники|Svi izvori
Ereignisdetails|Event details|Detalles del evento|Détails de l’événement|Olay ayrıntıları|Детали события|Detalji događaja
Akteure|Actors|Actores|Acteurs|Aktörler|Субъекты|Akteri
Warnungen|Alerts|Alertas|Alertes|Uyarılar|Оповещения|Upozorenja
Kritisch|Critical|Crítico|Critique|Kritik|Критический|Kritično
Hoch|High|Alto|Élevé|Yüksek|Высокий|Visoko
Mittel|Medium|Medio|Moyen|Orta|Средний|Srednje
Niedrig|Low|Bajo|Faible|Düşük|Низкий|Nisko
Offen|Open|Abierto|Ouvert|Açık|Открыт|Otvoreno
In Prüfung|Investigating|En investigación|En cours d’analyse|İnceleniyor|На проверке|U istrazi
Geschlossen|Closed|Cerrado|Fermé|Kapalı|Закрыт|Zatvoreno
Benutzer|Users|Usuarios|Utilisateurs|Kullanıcılar|Пользователи|Korisnici
Benutzer verwalten|Manage users|Gestionar usuarios|Gérer les utilisateurs|Kullanıcıları yönet|Управление пользователями|Upravljaj korisnicima
Berechtigungen|Permissions|Permisos|Autorisations|İzinler|Разрешения|Dozvole
Benutzer hinzufügen|Add user|Añadir usuario|Ajouter un utilisateur|Kullanıcı ekle|Добавить пользователя|Dodaj korisnika
Standort hinzufügen|Add site|Añadir sede|Ajouter un site|Konum ekle|Добавить объект|Dodaj lokaciju
Zone erstellen|Create zone|Crear zona|Créer une zone|Bölge oluştur|Создать зону|Kreiraj zonu
Zonentoken|Zone token|Token de zona|Jeton de zone|Bölge belirteci|Токен зоны|Token zone
Token kopieren|Copy token|Copiar token|Copier le jeton|Belirteci kopyala|Копировать токен|Kopiraj token
Widerrufen|Revoke|Revocar|Révoquer|İptal et|Отозвать|Opozovi
Gültig bis|Valid until|Válido hasta|Valable jusqu’au|Geçerlilik sonu|Действителен до|Važi do
Jetzt herunterladen|Download now|Descargar ahora|Télécharger maintenant|Şimdi indir|Скачать сейчас|Preuzmi sada
Installer erstellen|Create installer|Crear instalador|Créer l’installateur|Yükleyici oluştur|Создать установщик|Kreiraj instalater
Sprache|Language|Idioma|Langue|Dil|Язык|Jezik
Land|Country|País|Pays|Ülke|Страна|Država
Region & Sprache|Region & language|Región e idioma|Région et langue|Bölge ve dil|Регион и язык|Region i jezik
Server & Verbindung|Server & connection|Servidor y conexión|Serveur et connexion|Sunucu ve bağlantı|Сервер и соединение|Server i veza
Servername|Server name|Nombre del servidor|Nom du serveur|Sunucu adı|Имя сервера|Naziv servera
Bind-IP (intern)|Bind IP (internal)|IP de enlace (interna)|IP d’écoute (interne)|Bağlama IP’si (dahili)|IP привязки (внутренний)|IP vezivanja (interni)
Externer Dashboard-Port|External dashboard port|Puerto externo del panel|Port externe du tableau de bord|Harici panel portu|Внешний порт панели|Spoljni port kontrolne table
Externer Agent-Port|External agent port|Puerto externo del agente|Port externe de l’agent|Harici ajan portu|Внешний порт агента|Spoljni port agenta
Zeitzone|Time zone|Zona horaria|Fuseau horaire|Saat dilimi|Часовой пояс|Vremenska zona
Datumsformat|Date format|Formato de fecha|Format de date|Tarih biçimi|Формат даты|Format datuma
Uhrzeitformat|Time format|Formato de hora|Format de l’heure|Saat biçimi|Формат времени|Format vremena
Serverzeit|Server time|Hora del servidor|Heure du serveur|Sunucu saati|Время сервера|Vreme servera
Vorschau|Preview|Vista previa|Aperçu|Önizleme|Предпросмотр|Pregled
Kurz|Short|Corto|Court|Kısa|Краткий|Kratko
Mittel (Datum)|Medium|Medio|Moyen|Orta|Средний|Srednje
Lang|Long|Largo|Long|Uzun|Длинный|Dugo
Vollständig|Full|Completo|Complet|Tam|Полный|Potpuno
24 Stunden|24-hour|24 horas|24 heures|24 saat|24 часа|24 sata
12 Stunden|12-hour|12 horas|12 heures|12 saat|12 часов|12 sati
Standard der Organisation|Organization default|Predeterminado de la organización|Par défaut de l’organisation|Kuruluş varsayılanı|По умолчанию организации|Podrazumevano za organizaciju
Gespeichert|Saved|Guardado|Enregistré|Kaydedildi|Сохранено|Sačuvano
Laden …|Loading …|Cargando …|Chargement…|Yükleniyor…|Загрузка…|Učitavanje…
Neu laden|Reload|Recargar|Recharger|Yeniden yükle|Перезагрузить|Učitaj ponovo
Netzwerkänderung vormerken|Stage network change|Preparar cambio de red|Préparer le changement réseau|Ağ değişikliğini hazırla|Подготовить изменение сети|Pripremi promenu mreže
Ausstehende Änderung|Pending change|Cambio pendiente|Modification en attente|Bekleyen değişiklik|Ожидающее изменение|Promena na čekanju
Aktive Verbindung|Active connection|Conexión activa|Connexion active|Etkin bağlantı|Активное соединение|Aktivna veza
Befehl kopieren|Copy command|Copiar comando|Copier la commande|Komutu kopyala|Копировать команду|Kopiraj komandu
Kopiert|Copied|Copiado|Copié|Kopyalandı|Скопировано|Kopirano
Regionale Anzeigeeinstellungen gelten für Vigilyn und die Anmeldeseite. Sicherheitsereignisse bleiben in UTC gespeichert.|Regional display settings apply to Vigilyn and the login page. Security events remain stored in UTC.|Los ajustes regionales se aplican a Vigilyn y al inicio de sesión. Los eventos se conservan en UTC.|Les paramètres régionaux s’appliquent à Vigilyn et à la connexion. Les événements restent stockés en UTC.|Bölgesel ayarlar Vigilyn ve giriş sayfası için geçerlidir. Güvenlik olayları UTC olarak saklanır.|Региональные настройки действуют в Vigilyn и на странице входа. События безопасности хранятся в UTC.|Regionalna podešavanja važe za Vigilyn i prijavu. Bezbednosni događaji ostaju sačuvani u UTC.
Die Debian-Systemzeit und Netzwerkkonfiguration bleiben unverändert.|Debian system time and network configuration are unchanged.|La hora y la configuración de red de Debian no cambian.|L’heure système et le réseau Debian restent inchangés.|Debian sistem saati ve ağ yapılandırması değişmez.|Системное время и сеть Debian не изменяются.|Sistemsko vreme i mreža Debiana ostaju nepromenjeni.
TCP/TLS-Passthrough: Vigilyn stellt eigene Zertifikate bereit. NPM leitet die verschlüsselte Verbindung unverändert weiter.|TCP/TLS passthrough: Vigilyn provides its own certificates. NPM forwards the encrypted connection unchanged.|Paso TCP/TLS: Vigilyn proporciona sus certificados. NPM reenvía la conexión cifrada sin cambios.|Relais TCP/TLS : Vigilyn fournit ses certificats. NPM transmet la connexion chiffrée sans modification.|TCP/TLS geçişi: Vigilyn kendi sertifikalarını sağlar. NPM şifreli bağlantıyı değiştirmeden iletir.|Сквозной TCP/TLS: Vigilyn выдаёт свои сертификаты. NPM передаёт зашифрованное соединение без изменений.|TCP/TLS prosleđivanje: Vigilyn izdaje sopstvene sertifikate. NPM prosleđuje šifrovanu vezu neizmenjeno.
Die Änderung wird gespeichert, aber erst nach lokaler Freigabe am Debian-Server wirksam. Die lokale CA bleibt erhalten.|The change is saved but takes effect only after local approval on Debian. The local CA is preserved.|El cambio se guarda, pero solo se aplica tras la aprobación local en Debian. Se conserva la CA local.|La modification est enregistrée, mais ne s’applique qu’après approbation locale sur Debian. L’AC locale est conservée.|Değişiklik kaydedilir ancak Debian’da yerel onaydan sonra geçerli olur. Yerel CA korunur.|Изменение сохранено, но вступит в силу после локального подтверждения в Debian. Локальный ЦС сохраняется.|Promena se čuva, ali važi tek nakon lokalnog odobrenja na Debianu. Lokalni CA se zadržava.
Alte DNS-Namen und Ports weiterleiten, bis bestehende Agenten umgestellt sind.|Keep old DNS names and ports forwarded until existing agents migrate.|Mantén los nombres DNS y puertos anteriores hasta migrar los agentes.|Conservez les anciens noms DNS et ports jusqu’à la migration des agents.|Mevcut ajanlar taşınana kadar eski DNS adlarını ve portları yönlendir.|Сохраняйте маршрутизацию прежних DNS-имён и портов до миграции агентов.|Zadrži prosleđivanje starih DNS naziva i portova dok se agenti ne presele.
Netzwerk in der Browser-Demo nicht verfügbar.|Network settings are unavailable in the browser demo.|La red no está disponible en la demostración.|Le réseau est indisponible dans la démo.|Tarayıcı demosunda ağ ayarları kullanılamaz.|Настройки сети недоступны в демоверсии.|Mreža nije dostupna u demonstraciji.
Lokale Freigabe im Terminal erforderlich|Local terminal approval required|Se requiere aprobación local en terminal|Approbation locale dans le terminal requise|Yerel terminal onayı gerekli|Требуется локальное подтверждение в терминале|Potrebno lokalno odobrenje u terminalu
Intern: Dashboard 8443 · Agent 8444|Internal: dashboard 8443 · agent 8444|Interno: panel 8443 · agente 8444|Interne : tableau de bord 8443 · agent 8444|Dahili: panel 8443 · ajan 8444|Внутренние: панель 8443 · агент 8444|Interno: tabla 8443 · agent 8444
Admin-Kennwort zur Bestätigung|Admin password for confirmation|Contraseña de administrador para confirmar|Mot de passe administrateur pour confirmer|Onay için yönetici parolası|Пароль администратора для подтверждения|Administratorska lozinka za potvrdu
Systemsprache verwenden|Use organization language|Usar idioma de la organización|Utiliser la langue de l’organisation|Kuruluş dilini kullan|Использовать язык организации|Koristi jezik organizacije
Verbindung testen|Test connection|Probar conexión|Tester la connexion|Bağlantıyı test et|Проверить соединение|Testiraj vezu
Keine Änderung erforderlich|No change required|No es necesario cambiar|Aucune modification nécessaire|Değişiklik gerekmiyor|Изменение не требуется|Promena nije potrebna`);
 add(`Sicherheitsübersicht|Security overview|Resumen de seguridad|Vue de sécurité|Güvenlik özeti|Обзор безопасности|Bezbednosni pregled
Sicherheitslage, KI-Bedrohungen und Zusammenhänge auf einen Blick.|Security posture, AI threats and correlations at a glance.|Estado de seguridad, amenazas de IA y relaciones de un vistazo.|Situation de sécurité, menaces IA et corrélations en un coup d’œil.|Güvenlik durumu, yapay zekâ tehditleri ve ilişkiler bir bakışta.|Состояние безопасности, угрозы ИИ и связи с первого взгляда.|Bezbednosno stanje, AI pretnje i veze na jednom mestu.
Sicherheitsvorfälle|Security incidents|Incidentes de seguridad|Incidents de sécurité|Güvenlik olayları|Инциденты безопасности|Bezbednosni incidenti
Zusammengehörige Warnungen werden pro Zone zu einem Vorfall gebündelt.|Related alerts are grouped into incidents per zone.|Las alertas relacionadas se agrupan en incidentes por zona.|Les alertes liées sont regroupées par zone.|İlişkili uyarılar bölge bazında olaylarda birleştirilir.|Связанные оповещения объединяются в инциденты по зонам.|Povezana upozorenja se grupišu u incidente po zonama.
Alle erfassten Ereignisse mit Erklärung der Erkennung.|All recorded events with detection explanations.|Todos los eventos registrados con explicación de detección.|Tous les événements enregistrés avec explication de la détection.|Algılama açıklamasıyla tüm kaydedilen olaylar.|Все зарегистрированные события с объяснением обнаружения.|Svi evidentirani događaji sa objašnjenjem detekcije.
Regeln und automatische Mustererkennung für KI- und andere Bedrohungen.|Rules and automated pattern detection for AI and other threats.|Reglas y detección automática de patrones para amenazas de IA y otras.|Règles et détection automatique des motifs pour les menaces IA et autres.|AI ve diğer tehditler için kurallar ve otomatik örüntü algılama.|Правила и автоматическое распознавание шаблонов угроз ИИ и других угроз.|Pravila i automatsko otkrivanje obrazaca za AI i druge pretnje.
Datenquellen von Geräten bis KI-Anwendungen.|Data sources from devices to AI applications.|Fuentes de datos desde dispositivos hasta aplicaciones de IA.|Sources de données des appareils aux applications IA.|Cihazlardan AI uygulamalarına veri kaynakları.|Источники данных от устройств до приложений ИИ.|Izvori podataka od uređaja do AI aplikacija.
Geräte ansehen, neue Geräte hinzufügen und bei Bedrohungen reagieren.|View devices, add new devices and respond to threats.|Ver dispositivos, añadir otros y responder a amenazas.|Consultez et ajoutez des appareils, répondez aux menaces.|Cihazları görüntüle, ekle ve tehditlere müdahale et.|Просмотр, добавление устройств и реагирование на угрозы.|Pregledaj i dodaj uređaje i reaguj na pretnje.
Standorte, Geräte und Registrierungscodes für Zonen an einem Ort.|Sites, devices and zone registration codes in one place.|Sedes, dispositivos y códigos de registro por zona.|Sites, appareils et codes d’enregistrement par zone.|Konumlar, cihazlar ve bölge kayıt kodları tek yerde.|Объекты, устройства и коды регистрации зон в одном месте.|Lokacije, uređaji i kodovi registracije zona na jednom mestu.
Persönliche Konten und Zonenrechte direkt am Benutzer bearbeiten.|Edit personal accounts and zone permissions directly on the user.|Edita cuentas y permisos de zona en cada usuario.|Modifiez les comptes personnels et droits de zone par utilisateur.|Kişisel hesapları ve bölge izinlerini kullanıcıda düzenle.|Редактирование личных учётных записей и прав зон.|Uredi lične naloge i prava zona direktno za korisnika.
Offene Vorfälle|Open incidents|Incidentes abiertos|Incidents ouverts|Açık olaylar|Открытые инциденты|Otvoreni incidenti
Kritische Vorfälle|Critical incidents|Incidentes críticos|Incidents critiques|Kritik olaylar|Критические инциденты|Kritični incidenti
KI-bezogene Vorfälle|AI-related incidents|Incidentes relacionados con IA|Incidents liés à l’IA|AI ile ilgili olaylar|Инциденты, связанные с ИИ|Incidenti povezani sa AI
Analysierte Ereignisse|Analyzed events|Eventos analizados|Événements analysés|Analiz edilen olaylar|Проанализированные события|Analizirani događaji
Korrelierte Sicherheitsfälle|Correlated security cases|Casos de seguridad correlacionados|Cas de sécurité corrélés|İlişkili güvenlik vakaları|Связанные случаи безопасности|Korelisani bezbednosni slučajevi
Priorisierte Vorfälle|Prioritized incidents|Incidentes priorizados|Incidents prioritaires|Öncelikli olaylar|Приоритетные инциденты|Prioritetni incidenti
Nach Risiko sortiert|Sorted by risk|Ordenados por riesgo|Triés par risque|Riske göre sıralı|По риску|Sortirano prema riziku
Alle Vorfälle anzeigen|View all incidents|Ver todos los incidentes|Voir tous les incidents|Tüm olayları göster|Все инциденты|Prikaži sve incidente
Alle Vorfälle|All incidents|Todos los incidentes|Tous les incidents|Tüm olaylar|Все инциденты|Svi incidenti
Ereignisaktivität|Event activity|Actividad de eventos|Activité des événements|Olay etkinliği|Активность событий|Aktivnost događaja
Warnungen nach Quelle|Alerts by source|Alertas por fuente|Alertes par source|Kaynağa göre uyarılar|Оповещения по источникам|Upozorenja po izvoru
Mustererkennung|Pattern detection|Detección de patrones|Détection de motifs|Örüntü algılama|Распознавание шаблонов|Detekcija obrazaca
Vorfall untersuchen|Investigate incident|Investigar incidente|Examiner l’incident|Olayı incele|Расследовать инцидент|Istraži incident
Anomalien mit ML-Score|Anomalies with ML score|Anomalías con puntuación ML|Anomalies avec score ML|ML puanlı anomaliler|Аномалии с оценкой ML|Anomalije sa ML ocenom
Reine ML-Warnungen|ML-only alerts|Alertas solo ML|Alertes ML uniquement|Yalnızca ML uyarıları|Оповещения только ML|Samo ML upozorenja
Aktive Regeln|Active rules|Reglas activas|Règles actives|Etkin kurallar|Активные правила|Aktivna pravila
Importieren|Import|Importar|Importer|İçe aktar|Импортировать|Uvezi
Quelle|Source|Fuente|Source|Kaynak|Источник|Izvor
Zeitpunkt|Timestamp|Marca de tiempo|Horodatage|Zaman damgası|Время события|Vremenska oznaka
Aktion|Action|Acción|Action|İşlem|Действие|Radnja
Erklärbare Bewertung|Explainable assessment|Evaluación explicable|Évaluation explicable|Açıklanabilir değerlendirme|Объяснимая оценка|Objašnjiva procena
Erkennungsregel|Detection rule|Regla de detección|Règle de détection|Algılama kuralı|Правило обнаружения|Pravilo detekcije
Beobachtete Zusammenhänge|Observed correlations|Relaciones observadas|Corrélations observées|Gözlenen ilişkiler|Наблюдаемые связи|Uočene veze
Chronologische Korrelation – keine bewiesene Kausalität|Chronological correlation – not proven causation|Correlación cronológica, no causalidad demostrada|Corrélation chronologique, causalité non démontrée|Kronolojik ilişki – kanıtlanmış nedensellik değil|Хронологическая корреляция — причинность не доказана|Hronološka korelacija – uzročnost nije dokazana
Keine Ereignisse für diese Quelle.|No events for this source.|No hay eventos de esta fuente.|Aucun événement pour cette source.|Bu kaynak için olay yok.|Нет событий для этого источника.|Nema događaja za ovaj izvor.
Keine passenden Ereignisse.|No matching events.|No hay eventos coincidentes.|Aucun événement correspondant.|Eşleşen olay yok.|Нет подходящих событий.|Nema odgovarajućih događaja.
Registrierungscodes|Registration codes|Códigos de registro|Codes d’enregistrement|Kayıt kodları|Коды регистрации|Kodovi registracije
＋ Gerät hinzufügen|＋ Add device|＋ Añadir dispositivo|＋ Ajouter un appareil|＋ Cihaz ekle|＋ Добавить устройство|＋ Dodaj uređaj
Geräte hinzufügen|Add devices|Añadir dispositivos|Ajouter des appareils|Cihaz ekle|Добавить устройства|Dodaj uređaje
Gerätename|Device name|Nombre del dispositivo|Nom de l’appareil|Cihaz adı|Имя устройства|Naziv uređaja
Installationsdatei erstellen|Create installer file|Crear archivo de instalación|Créer le fichier d’installation|Kurulum dosyası oluştur|Создать установочный файл|Kreiraj instalacionu datoteku
Datei ist bereit|File is ready|El archivo está listo|Le fichier est prêt|Dosya hazır|Файл готов|Datoteka je spremna
Gerät mit Zonentoken hinzufügen|Add device with zone token|Añadir dispositivo con token de zona|Ajouter un appareil avec jeton de zone|Bölge belirteci ile cihaz ekle|Добавить устройство с токеном зоны|Dodaj uređaj tokenom zone
Agenten-Kit laden|Download agent kit|Descargar kit del agente|Télécharger le kit agent|Ajan kitini indir|Скачать комплект агента|Preuzmi paket agenta
Kontrollserver und Agenten herunterladen|Download controller and agents|Descargar controlador y agentes|Télécharger contrôleur et agents|Denetleyici ve ajanları indir|Скачать контроллер и агенты|Preuzmi kontroler i agente
＋ Unterzone|＋ Subzone|＋ Subzona|＋ Sous-zone|＋ Alt bölge|＋ Подзона|＋ Podzona
＋ Benutzer anlegen|＋ Create user|＋ Crear usuario|＋ Créer un utilisateur|＋ Kullanıcı oluştur|＋ Создать пользователя|＋ Kreiraj korisnika
Unterzonen|Subzones|Subzonas|Sous-zones|Alt bölgeler|Подзоны|Podzone
Hierarchie|Hierarchy|Jerarquía|Hiérarchie|Hiyerarşi|Иерархия|Hijerarhija
Gesamte Organisation|Entire organization|Toda la organización|Toute l’organisation|Tüm kuruluş|Вся организация|Cela organizacija
Benutzerzugriff|User access|Acceso de usuarios|Accès utilisateur|Kullanıcı erişimi|Доступ пользователей|Korisnički pristup
Kennwort zurücksetzen|Reset password|Restablecer contraseña|Réinitialiser le mot de passe|Parolayı sıfırla|Сбросить пароль|Resetuj lozinku
Kennwort kopieren|Copy password|Copiar contraseña|Copier le mot de passe|Parolayı kopyala|Копировать пароль|Kopiraj lozinku
Dienst & Verbindung|Service & connection|Servicio y conexión|Service et connexion|Hizmet ve bağlantı|Служба и соединение|Servis i veza
Aktionsverlauf|Action history|Historial de acciones|Historique des actions|İşlem geçmişi|История действий|Istorija radnji
Netzwerk & Schutz|Network & protection|Red y protección|Réseau et protection|Ağ ve koruma|Сеть и защита|Mreža i zaštita
Virenschutz|Antivirus|Antivirus|Antivirus|Virüs koruması|Антивирус|Antivirus
Nur fest definierte Aktionen · kein Remote-Terminal|Only predefined actions · no remote terminal|Solo acciones predefinidas · sin terminal remoto|Actions prédéfinies uniquement · sans terminal distant|Yalnızca önceden tanımlı işlemler · uzak terminal yok|Только предопределённые действия · без удалённого терминала|Samo unapred definisane radnje · bez daljinskog terminala
Automatische Isolation|Automatic isolation|Aislamiento automático|Isolement automatique|Otomatik yalıtım|Автоматическая изоляция|Automatska izolacija
Automatisch prüfen & quarantänisieren|Automatic scan & quarantine|Análisis y cuarentena automáticos|Analyse et quarantaine automatiques|Otomatik tarama ve karantina|Автоматическая проверка и карантин|Automatsko skeniranje i karantin
Isolieren|Isolate|Aislar|Isoler|Yalıt|Изолировать|Izoluj
Betroffene Geräte & Maßnahmen|Affected devices & actions|Dispositivos afectados y medidas|Appareils concernés et mesures|Etkilenen cihazlar ve işlemler|Затронутые устройства и меры|Pogođeni uređaji i mere
Gerätemenü öffnen|Open device menu|Abrir menú del dispositivo|Ouvrir le menu appareil|Cihaz menüsünü aç|Открыть меню устройства|Otvori meni uređaja
Freigabe prüfen|Review approval|Revisar autorización|Vérifier l’autorisation|Onayı incele|Проверить одобрение|Proveri odobrenje
Remote-Wipe-Richtlinie|Remote wipe policy|Política de borrado remoto|Politique d’effacement distant|Uzaktan silme ilkesi|Политика удалённого стирания|Politika daljinskog brisanja
Vier-Augen-Prinzip|Two-person approval|Aprobación de dos personas|Validation à deux personnes|Çift onay|Подтверждение двумя лицами|Dvostruko odobrenje
Einzelbestätigung|Single approval|Aprobación individual|Validation individuelle|Tek onay|Единоличное подтверждение|Pojedinačno odobrenje
Begründung|Reason|Motivo|Motif|Gerekçe|Причина|Razlog
Aktuelles Administratorkennwort|Current admin password|Contraseña actual de administrador|Mot de passe administrateur actuel|Mevcut yönetici parolası|Текущий пароль администратора|Trenutna administratorska lozinka
Keine direkte Löschung.|No direct deletion.|No hay borrado directo.|Aucune suppression directe.|Doğrudan silme yok.|Нет прямого удаления.|Nema direktnog brisanja.
Remote-Wipe beantragen|Request remote wipe|Solicitar borrado remoto|Demander un effacement distant|Uzaktan silme iste|Запросить удалённое стирание|Zatraži daljinsko brisanje
Remote-Wipe frei geben|Approve remote wipe|Autorizar borrado remoto|Autoriser un effacement distant|Uzaktan silmeyi onayla|Одобрить удалённое стирание|Odobri daljinsko brisanje
Löschantrag freigeben|Approve wipe request|Aprobar solicitud de borrado|Approuver la demande d’effacement|Silme isteğini onayla|Одобрить запрос стирания|Odobri zahtev za brisanje
Löschantrag stornieren|Cancel wipe request|Cancelar solicitud de borrado|Annuler la demande d’effacement|Silme isteğini iptal et|Отменить запрос стирания|Otkaži zahtev za brisanje
Verbunden|Connected|Conectado|Connecté|Bağlı|Подключён|Povezan
Unbekannt|Unknown|Desconocido|Inconnu|Bilinmiyor|Неизвестно|Nepoznato
Wartet|Pending|Pendiente|En attente|Bekliyor|Ожидает|Na čekanju
Gesendet|Sent|Enviado|Envoyé|Gönderildi|Отправлено|Poslato
Freigegeben|Released|Liberado|Libéré|Serbest bırakıldı|Разрешено|Oslobođeno
Fehlgeschlagen|Failed|Fallido|Échec|Başarısız|Ошибка|Neuspešno
Abgelaufen|Expired|Caducado|Expiré|Süresi doldu|Истёк|Isteklo
Abgelehnt|Rejected|Rechazado|Refusé|Reddedildi|Отклонено|Odbijeno
Storniert|Cancelled|Cancelado|Annulé|İptal edildi|Отменено|Otkazano
Erreichbar|Reachable|Accesible|Joignable|Erişilebilir|Доступен|Dostupan
Scan läuft|Scan running|Análisis en curso|Analyse en cours|Tarama sürüyor|Проверка выполняется|Skeniranje je u toku
Scan fehlgeschlagen|Scan failed|Error de análisis|Échec de l’analyse|Tarama başarısız|Ошибка проверки|Skeniranje neuspešno
Scan angefordert|Scan requested|Análisis solicitado|Analyse demandée|Tarama istendi|Проверка запрошена|Skeniranje zatraženo
Scanner nicht verfügbar|Scanner unavailable|Escáner no disponible|Scanner indisponible|Tarayıcı kullanılamıyor|Сканер недоступен|Skener nije dostupan
Scan abgebrochen|Scan cancelled|Análisis cancelado|Analyse annulée|Tarama iptal edildi|Проверка отменена|Skeniranje otkazano
Quarantäne gemeldet|Quarantine reported|Cuarentena notificada|Quarantaine signalée|Karantina bildirildi|Карантин зарегистрирован|Karantin prijavljen
Keine Funde im Scanbereich|No findings in scan scope|Sin hallazgos en el área analizada|Aucun résultat dans la zone analysée|Tarama alanında bulgu yok|Нет находок в области проверки|Nema nalaza u opsegu skeniranja
Gerätedaten aktualisieren|Refresh device data|Actualizar datos del dispositivo|Actualiser les données de l’appareil|Cihaz verilerini yenile|Обновить данные устройства|Osveži podatke uređaja
Systeminventar abrufen|Fetch system inventory|Obtener inventario del sistema|Récupérer l’inventaire système|Sistem envanterini al|Получить инвентаризацию системы|Preuzmi inventar sistema
Fund quarantänisieren|Quarantine finding|Poner hallazgo en cuarentena|Mettre le résultat en quarantaine|Bulguyu karantinaya al|Поместить находку в карантин|Stavi nalaz u karantin
Kennwortbestätigung fehlgeschlagen|Password confirmation failed|Error al confirmar contraseña|Confirmation du mot de passe échouée|Parola doğrulaması başarısız|Не удалось подтвердить пароль|Potvrda lozinke nije uspela
Anmeldename oder Kennwort ungültig|Invalid username or password|Usuario o contraseña no válidos|Identifiant ou mot de passe incorrect|Geçersiz kullanıcı adı veya parola|Неверное имя пользователя или пароль|Nevažeće korisničko ime ili lozinka
Kennwörter stimmen nicht überein|Passwords do not match|Las contraseñas no coinciden|Les mots de passe ne correspondent pas|Parolalar eşleşmiyor|Пароли не совпадают|Lozinke se ne podudaraju`);
 add(`Verbindungsdiagnose|Connection diagnostics|Diagnóstico de conexión|Diagnostic de connexion|Bağlantı tanılama|Диагностика подключения|Dijagnostika veze
Diagnose|Diagnostics|Diagnóstico|Diagnostic|Tanılama|Диагностика|Dijagnostika
TLS-Richtlinie|TLS policy|Política TLS|Politique TLS|TLS ilkesi|Политика TLS|TLS politika
Dashboard · lokal|Dashboard · local|Panel · local|Tableau de bord · local|Panel · yerel|Панель · локально|Panel · lokalno
Agent · lokal|Agent · local|Agente · local|Agent · local|Aracı · yerel|Агент · локально|Agent · lokalno
DNS-Auflösung|DNS resolution|Resolución DNS|Résolution DNS|DNS çözümlemesi|Разрешение DNS|DNS razrešavanje
Dashboard · Proxy|Dashboard · proxy|Panel · proxy|Tableau de bord · proxy|Panel · proxy|Панель · прокси|Panel · proksi
Agent · Proxy|Agent · proxy|Agente · proxy|Agent · proxy|Aracı · proxy|Агент · прокси|Agent · proksi
Verbindung und Zertifikat bestätigt|Connection and certificate verified|Conexión y certificado verificados|Connexion et certificat vérifiés|Bağlantı ve sertifika doğrulandı|Подключение и сертификат проверены|Veza i sertifikat potvrđeni
Strikte Hybrid-TLS-Richtlinie aktiv|Strict hybrid TLS policy active|Política estricta de TLS híbrido activa|Politique TLS hybride stricte active|Katı hibrit TLS ilkesi etkin|Строгая гибридная политика TLS активна|Stroga hibridna TLS politika aktivna
TLS-Richtlinie nicht bestätigt|TLS policy not verified|Política TLS no verificada|Politique TLS non vérifiée|TLS ilkesi doğrulanmadı|Политика TLS не подтверждена|TLS politika nije potvrđena
Lokales Zertifikat nicht verfügbar|Local certificate unavailable|Certificado local no disponible|Certificat local indisponible|Yerel sertifika kullanılamıyor|Локальный сертификат недоступен|Lokalni sertifikat nije dostupan
Anderes Serverzertifikat als erwartet|Unexpected server certificate|Certificado del servidor inesperado|Certificat serveur inattendu|Beklenmeyen sunucu sertifikası|Неожиданный сертификат сервера|Neočekivani sertifikat servera
Zertifikat läuft bald ab|Certificate expires soon|El certificado caduca pronto|Le certificat expire bientôt|Sertifikanın süresi yakında doluyor|Срок действия сертификата скоро истечёт|Sertifikat uskoro ističe
Zertifikat oder Hostname ungültig|Invalid certificate or hostname|Certificado o nombre de host no válido|Certificat ou nom d’hôte invalide|Geçersiz sertifika veya ana makine adı|Недействительный сертификат или имя хоста|Nevažeći sertifikat ili ime hosta
TLS 1.3 erforderlich|TLS 1.3 required|Se requiere TLS 1.3|TLS 1.3 requis|TLS 1.3 gerekli|Требуется TLS 1.3|Potreban je TLS 1.3
Unerwartete Dienstantwort|Unexpected service response|Respuesta del servicio inesperada|Réponse du service inattendue|Beklenmeyen hizmet yanıtı|Неожиданный ответ службы|Neočekivan odgovor servisa
TLS-Verbindung fehlgeschlagen|TLS connection failed|Falló la conexión TLS|Échec de la connexion TLS|TLS bağlantısı başarısız|Ошибка подключения TLS|TLS veza nije uspela
TCP-Verbindung fehlgeschlagen|TCP connection failed|Falló la conexión TCP|Échec de la connexion TCP|TCP bağlantısı başarısız|Ошибка подключения TCP|TCP veza nije uspela
Dienstprüfung fehlgeschlagen|Service check failed|Falló la comprobación del servicio|Échec du contrôle du service|Hizmet kontrolü başarısız|Проверка службы не удалась|Provera servisa nije uspela
Klassische Schlüsselvereinbarung akzeptiert|Classical key agreement accepted|Intercambio clásico de claves aceptado|Échange de clés classique accepté|Klasik anahtar anlaşması kabul edildi|Классическое согласование ключей принято|Klasična razmena ključeva prihvaćena
Klassischer Negativtest nicht eindeutig|Classical-only test inconclusive|Prueba clásica no concluyente|Test classique non concluant|Klasik test belirsiz|Классический тест не дал результата|Klasični test nije dao jasan rezultat
Name aufgelöst|Name resolved|Nombre resuelto|Nom résolu|Ad çözümlendi|Имя разрешено|Ime je razrešeno
Zwei DNS-Adressen werden geprüft|Two DNS addresses are checked|Se comprueban dos direcciones DNS|Deux adresses DNS sont vérifiées|İki DNS adresi kontrol ediliyor|Проверяются два DNS-адреса|Proveravaju se dve DNS adrese
DNS-Auflösung fehlgeschlagen|DNS resolution failed|Falló la resolución DNS|Échec de la résolution DNS|DNS çözümlemesi başarısız|Ошибка разрешения DNS|DNS razrešavanje nije uspelo
DNS-Auflösung erforderlich|DNS resolution required|Se requiere resolución DNS|Résolution DNS requise|DNS çözümlemesi gerekli|Требуется разрешение DNS|Potrebno je DNS razrešavanje
Diagnose konnte nicht abgeschlossen werden|Diagnostics could not complete|No se pudo completar el diagnóstico|Diagnostic incomplet|Tanılama tamamlanamadı|Диагностику не удалось завершить|Dijagnostika nije završena
Bestanden|Passed|Correcto|Réussi|Başarılı|Пройдено|Uspešno
Hinweis|Notice|Aviso|Information|Bilgi|Примечание|Napomena
Übersprungen|Skipped|Omitido|Ignoré|Atlandı|Пропущено|Preskočeno
Gültig bis|Valid until|Válido hasta|Valide jusqu’au|Geçerlilik sonu|Действителен до|Važi do
Tage verbleibend|days remaining|días restantes|jours restants|gün kaldı|дней осталось|dana preostalo
Klassischer Schlüsselwechsel|Classical key exchange|Intercambio clásico de claves|Échange de clés classique|Klasik anahtar değişimi|Классический обмен ключами|Klasična razmena ključeva
Abgewiesen|Rejected|Rechazado|Rejeté|Reddedildi|Отклонено|Odbijeno
Akzeptiert|Accepted|Aceptado|Accepté|Kabul edildi|Принято|Prihvaćeno
Nicht eindeutig|Inconclusive|No concluyente|Non concluant|Belirsiz|Неоднозначно|Neodređeno
Diagnose nur auf dem installierten PQ-Controller verfügbar.|Diagnostics are only available on the installed PQ controller.|Diagnóstico solo disponible en el controlador PQ instalado.|Diagnostic disponible uniquement sur le contrôleur PQ installé.|Tanılama yalnızca kurulu PQ denetleyicisinde kullanılabilir.|Диагностика доступна только на установленном PQ-контроллере.|Dijagnostika je dostupna samo na instaliranom PQ kontroleru.
Prüfung läuft …|Checking …|Comprobando …|Vérification en cours …|Kontrol ediliyor …|Проверка …|Provera je u toku …
Fehler gefunden|Issues found|Errores detectados|Erreurs détectées|Hata bulundu|Обнаружены ошибки|Pronađene greške
Hinweise vorhanden|Notices available|Hay avisos|Informations disponibles|Uyarı var|Есть замечания|Postoje napomene
Prüfungen bestanden|Checks passed|Comprobaciones correctas|Vérifications réussies|Kontroller başarılı|Проверки пройдены|Provere uspešne
Noch nicht geprüft|Not yet checked|Aún no comprobado|Pas encore vérifié|Henüz kontrol edilmedi|Ещё не проверено|Još nije provereno
Verbindung prüfen|Check connection|Comprobar conexión|Tester la connexion|Bağlantıyı kontrol et|Проверить подключение|Proveri vezu
Erneute Prüfung nach kurzer Wartezeit.|Wait briefly before checking again.|Espera un momento antes de repetir la prueba.|Patientez avant de relancer le contrôle.|Yeniden kontrol etmeden önce kısa süre bekleyin.|Подождите немного перед повторной проверкой.|Sačekajte kratko pre ponovne provere.
Letzte Prüfung|Last check|Última comprobación|Dernière vérification|Son kontrol|Последняя проверка|Poslednja provera
Registrierte Geräte|Registered devices|Dispositivos registrados|Appareils enregistrés|Kayıtlı cihazlar|Зарегистрированные устройства|Registrovani uređaji
Kontakt in 90 Sekunden|Contact within 90 seconds|Contacto en los últimos 90 segundos|Contact dans les 90 dernières secondes|Son 90 saniyede iletişim|Контакт за последние 90 секунд|Kontakt u poslednjih 90 sekundi
PQ-Agent-Diagnose aktuell|Recent PQ agent diagnostics|Diagnóstico reciente de agentes PQ|Diagnostic agent PQ récent|Güncel PQ aracı tanılaması|Актуальная диагностика PQ-агентов|Sveža PQ dijagnostika agenta
Agent-Zahlen sind eine Momentaufnahme beim Prüfstart, kein aktiver Gerätetest.|Agent counts are a snapshot at check start, not an active device test.|Los recuentos se capturan al inicio, no son pruebas activas de dispositivos.|Les nombres sont relevés au début, sans test actif des appareils.|Aracı sayıları kontrol başlangıcındaki anlık görüntüdür, cihaz testi değildir.|Числа отражают состояние на начало проверки, а не активный тест устройств.|Brojevi agenata su presek na početku provere, ne aktivni test uređaja.
Proxy-Prüfungen erfolgen vom Vigilyn-Server aus. Externe Erreichbarkeit separat aus einem anderen Netz prüfen; NAT-Loopback oder internes DNS können abweichen.|Proxy checks run from the Vigilyn server. Verify external access separately from another network; NAT loopback or internal DNS may differ.|Las pruebas del proxy se ejecutan desde el servidor Vigilyn. Verifica el acceso externo desde otra red; NAT loopback o DNS interno pueden diferir.|Les tests proxy partent du serveur Vigilyn. Vérifiez l’accès externe depuis un autre réseau ; le NAT loopback ou le DNS interne peut différer.|Proxy kontrolleri Vigilyn sunucusundan yapılır. Dış erişimi başka ağdan doğrulayın; NAT loopback veya iç DNS farklı olabilir.|Проверки прокси выполняются с сервера Vigilyn. Внешний доступ проверяйте из другой сети; NAT loopback и внутренний DNS могут отличаться.|Provere proksija se vrše sa Vigilyn servera. Spoljni pristup proverite iz druge mreže; NAT loopback ili interni DNS mogu se razlikovati.
Prüft DNS, TCP, TLS-Zertifikate, Hybrid-TLS und Agent-Kontakte. Keine Konfigurationsänderungen.|Checks DNS, TCP, TLS certificates, hybrid TLS and agent contact. No configuration changes.|Comprueba DNS, TCP, certificados TLS, TLS híbrido y contactos de agentes. Sin cambios de configuración.|Vérifie DNS, TCP, certificats TLS, TLS hybride et contacts agents. Aucun changement de configuration.|DNS, TCP, TLS sertifikaları, hibrit TLS ve aracı iletişimini kontrol eder. Yapılandırma değişmez.|Проверяет DNS, TCP, сертификаты TLS, гибридный TLS и контакты агентов. Настройки не изменяются.|Proverava DNS, TCP, TLS sertifikate, hibridni TLS i kontakte agenata. Bez promene konfiguracije.
Prüfung dauert länger. Neu laden, um den Status abzurufen.|Check is taking longer. Reload to retrieve its status.|La prueba tarda más. Recarga para consultar el estado.|Le contrôle dure plus longtemps. Rechargez pour obtenir son état.|Kontrol uzuyor. Durumu almak için yeniden yükleyin.|Проверка занимает больше времени. Обновите для получения статуса.|Provera traje duže. Ponovo učitajte za status.`);
 add(`Serverüberwachung|Server monitoring|Supervisión del servidor|Surveillance du serveur|Sunucu izleme|Мониторинг сервера|Nadzor servera
Serverwarnungen|Server alerts|Alertas del servidor|Alertes serveur|Sunucu uyarıları|Оповещения сервера|Upozorenja servera
Dashboard-Zertifikat|Dashboard certificate|Certificado del panel|Certificat du tableau de bord|Panel sertifikası|Сертификат панели|Sertifikat panela
Dashboard-CA|Dashboard CA|CA del panel|AC du tableau de bord|Panel CA|CA панели|CA panela
Agent-Zertifikat|Agent certificate|Certificado del agente|Certificat agent|Aracı sertifikası|Сертификат агента|Sertifikat agenta
Agent-CA|Agent CA|CA del agente|AC agent|Aracı CA|CA агента|CA agenta
Zertifikat gültig|Certificate valid|Certificado válido|Certificat valide|Sertifika geçerli|Сертификат действителен|Sertifikat važi
Zertifikat abgelaufen|Certificate expired|Certificado caducado|Certificat expiré|Sertifika süresi doldu|Срок сертификата истёк|Sertifikat je istekao
Erstmals erkannt|First detected|Primera detección|Première détection|İlk tespit|Впервые обнаружено|Prvi put otkriveno
Zuletzt festgestellt|Last observed|Última detección|Dernière observation|Son tespit|Последнее обнаружение|Poslednji put zabeleženo
Behoben am|Resolved at|Resuelto el|Résolu le|Çözülme zamanı|Устранено|Rešeno
Behoben|Resolved|Resuelto|Résolu|Çözüldü|Устранено|Rešeno
Überwachung nur auf dem installierten PQ-Controller verfügbar.|Monitoring only available on the installed PQ controller.|Supervisión solo disponible en el controlador PQ instalado.|Surveillance disponible uniquement sur le contrôleur PQ installé.|İzleme yalnız kurulu PQ denetleyicisinde kullanılabilir.|Мониторинг доступен только на установленном PQ-контроллере.|Nadzor je dostupan samo na instaliranom PQ kontroleru.
Automatik pausiert|Automatic checks paused|Comprobación automática en pausa|Contrôles automatiques en pause|Otomatik kontroller duraklatıldı|Автоматические проверки приостановлены|Automatske provere pauzirane
Aktive Serverwarnungen|Active server alerts|Alertas activas del servidor|Alertes serveur actives|Etkin sunucu uyarıları|Активные оповещения сервера|Aktivna upozorenja servera
Keine aktiven Serverwarnungen|No active server alerts|Sin alertas activas|Aucune alerte serveur active|Etkin sunucu uyarısı yok|Нет активных оповещений|Nema aktivnih upozorenja
Aktive Warnungen|Active alerts|Alertas activas|Alertes actives|Etkin uyarılar|Активные оповещения|Aktivna upozorenja
Zuletzt behobene Warnungen|Recently resolved alerts|Alertas resueltas recientes|Alertes récemment résolues|Son çözülen uyarılar|Недавно устранённые оповещения|Nedavno rešena upozorenja
Nur Serverperspektive; keine externe Verfügbarkeitsgarantie. Warnungen bleiben bis zur positiven Gegenprüfung aktiv.|Server perspective only; no external availability guarantee. Alerts remain active until a successful recheck.|Solo perspectiva del servidor; sin garantía externa. Las alertas siguen activas hasta una comprobación satisfactoria.|Perspective serveur uniquement, sans garantie externe. Les alertes restent actives jusqu’à un contrôle réussi.|Yalnız sunucu bakış açısı; dış erişim garantisi yok. Uyarılar başarılı kontrolden önce kapanmaz.|Только со стороны сервера; без гарантии внешнего доступа. Оповещения активны до успешной повторной проверки.|Samo perspektiva servera, bez garancije spoljne dostupnosti. Upozorenja ostaju aktivna do uspešne provere.
Automatisch überwachen|Monitor automatically|Supervisar automáticamente|Surveiller automatiquement|Otomatik izle|Автоматический мониторинг|Automatski nadziraj
Prüfintervall|Check interval|Intervalo de comprobación|Intervalle de contrôle|Kontrol aralığı|Интервал проверки|Interval provere
5 Minuten|5 minutes|5 minutos|5 minutes|5 dakika|5 минут|5 minuta
15 Minuten|15 minutes|15 minutos|15 minutes|15 dakika|15 минут|15 minuta
30 Minuten|30 minutes|30 minutos|30 minutes|30 dakika|30 минут|30 minuta
60 Minuten|60 minutes|60 minutos|60 minutes|60 dakika|60 минут|60 minuta
Automatische Verbindungstests und Zertifikatswarnungen, auch wenn kein Administrator angemeldet ist.|Automatic connection checks and certificate alerts, even when no administrator is signed in.|Pruebas automáticas de conexión y alertas de certificados incluso sin un administrador conectado.|Tests automatiques de connexion et alertes de certificats même sans administrateur connecté.|Yönetici oturumu açık olmasa da otomatik bağlantı kontrolleri ve sertifika uyarıları.|Автоматические проверки подключения и оповещения сертификатов даже без входа администратора.|Automatske provere veze i upozorenja o sertifikatima čak i bez prijavljenog administratora.`);
 add(`Agent-Updates|Agent updates|Actualizaciones de agentes|Mises à jour des agents|Ajan güncellemeleri|Обновления агентов|Ažuriranje agenata
Agent-Versionen|Agent versions|Versiones de agentes|Versions des agents|Ajan sürümleri|Версии агентов|Verzije agenata
Installierte Version|Installed version|Versión instalada|Version installée|Yüklü sürüm|Установленная версия|Instalirana verzija
Verfügbares Update|Available update|Actualización disponible|Mise à jour disponible|Mevcut güncelleme|Доступное обновление|Dostupno ažuriranje
Lokale Freigabe|Local approval|Autorización local|Autorisation locale|Yerel onay|Локальное разрешение|Lokalno odobrenje
Automatisch (lokal freigegeben)|Automatic (locally enabled)|Automático (autorización local)|Automatique (autorisé localement)|Otomatik (yerel onaylı)|Автоматически (локально разрешено)|Automatski (lokalno omogućeno)
Nicht freigegeben|Not enabled|No autorizado|Non autorisé|Etkin değil|Не разрешено|Nije omogućeno
Nicht gemeldet|Not reported|Sin informar|Non signalé|Bildirilmedi|Нет данных|Nije prijavljeno
Version wählen|Choose version|Elegir versión|Choisir la version|Sürüm seç|Выбрать версию|Izaberi verziju
Signierte Version bereitstellen|Provide signed version|Proporcionar versión firmada|Fournir une version signée|İmzalı sürüm sağla|Добавить подписанную версию|Dodaj potpisanu verziju
Signiertes Paket|Signed package|Paquete firmado|Paquet signé|İmzalı paket|Подписанный пакет|Potpisani paket
Signaturschlüssel vorhanden|Signing key available|Clave de firma disponible|Clé de signature disponible|İmza anahtarı mevcut|Ключ подписи установлен|Ključ za potpisivanje dostupan
Signaturschlüssel fehlt|Signing key missing|Falta la clave de firma|Clé de signature manquante|İmza anahtarı eksik|Ключ подписи отсутствует|Nedostaje ključ za potpisivanje
Version importieren|Import version|Importar versión|Importer la version|Sürümü içe aktar|Импортировать версию|Uvezi verziju
Rollout einreihen|Queue rollout|Programar despliegue|Planifier le déploiement|Dağıtımı sıraya al|Поставить обновление в очередь|Zakaži ažuriranje
Rollout-Verlauf|Rollout history|Historial de despliegues|Historique des déploiements|Dağıtım geçmişi|История обновлений|Istorija ažuriranja
Heruntergeladen|Downloaded|Descargado|Téléchargé|İndirildi|Загружено|Preuzeto
Bereit zur Installation|Ready to install|Listo para instalar|Prêt à installer|Kuruluma hazır|Готово к установке|Spremno za instalaciju
Installiert gemeldet|Installation reported|Instalación notificada|Installation signalée|Kurulum bildirildi|Установка подтверждена агентом|Instalacija prijavljena
Zurückgesetzt|Rolled back|Revertido|Version restaurée|Geri alındı|Выполнен откат|Vraćena prethodna verzija
Storniert|Cancelled|Cancelado|Annulé|İptal edildi|Отменено|Otkazano
Abgelaufen|Expired|Caducado|Expiré|Süresi doldu|Истекло|Isteklo
Stornieren|Cancel|Cancelar|Annuler|İptal et|Отменить|Otkaži
Versionen, signierte Pakete und kontrollierte Testgruppen|Versions, signed packages and controlled test groups|Versiones, paquetes firmados y grupos de prueba controlados|Versions, paquets signés et groupes de test contrôlés|Sürümler, imzalı paketler ve kontrollü test grupları|Версии, подписанные пакеты и тестовые группы|Verzije, potpisani paketi i kontrolisane test grupe`);
 add(`Verhaltensanalyse|Behavior analytics|Análisis de comportamiento|Analyse comportementale|Davranış analizi|Анализ поведения|Analiza ponašanja
Endpunkt|Endpoint|Punto de conexión|Terminal|Uç nokta|Конечная точка|Krajnji uređaj
Sichtbare Geräte|Visible devices|Dispositivos visibles|Appareils visibles|Görünen cihazlar|Видимые устройства|Vidljivi uređaji
Geräte mit Referenz|Devices with baseline|Dispositivos con referencia|Appareils avec référence|Referanslı cihazlar|Устройства с эталоном|Uređaji sa referencom
Abweichungen|Deviations|Desviaciones|Écarts|Sapmalar|Отклонения|Odstupanja
Abweichung|Deviation|Desviación|Écart|Sapma|Отклонение|Odstupanje
Keine Telemetrie|No telemetry|Sin telemetría|Aucune télémétrie|Telemetri yok|Нет телеметрии|Nema telemetrije
Referenz fehlt|No baseline|Sin referencia|Pas de référence|Referans yok|Нет эталона|Nema reference
Keine aktuellen Daten|No recent data|Sin datos recientes|Aucune donnée récente|Güncel veri yok|Нет свежих данных|Nema novih podataka
Normalprofil|Behavior baseline|Perfil normal|Profil de référence|Normal davranış profili|Эталон поведения|Profil normalnog ponašanja
Normalprofil erstellen|Create baseline|Crear referencia|Créer la référence|Referans oluştur|Создать эталон|Kreiraj referencu
Normalprofil neu erstellen|Rebuild baseline|Reconstruir referencia|Recréer la référence|Referansı yeniden oluştur|Пересоздать эталон|Ponovo kreiraj referencu
Geprüfter Referenzzeitraum|Reviewed reference period|Período de referencia revisado|Période de référence vérifiée|İncelenen referans dönemi|Проверенный эталонный период|Provereni referentni period
Merkmal|Feature|Característica|Caractéristique|Özellik|Признак|Osobina
Beobachtet|Observed|Observado|Observé|Gözlenen|Наблюдаемое|Uočeno
Normalwert|Baseline value|Valor de referencia|Valeur de référence|Referans değer|Эталонное значение|Referentna vrednost
Messungen|Measurements|Mediciones|Mesures|Ölçümler|Измерения|Merenja
Trainiert|Trained|Entrenado|Entraîné|Eğitildi|Обучено|Obučeno
Wartungsfenster|Maintenance windows|Ventanas de mantenimiento|Fenêtres de maintenance|Bakım pencereleri|Окна обслуживания|Termini održavanja
Eigenes Zeitfenster|Own window|Ventana propia|Fenêtre propre|Kendi penceresi|Собственное окно|Sopstveni termin
Kein eigenes Zeitfenster|No own window|Sin ventana propia|Pas de fenêtre propre|Kendi penceresi yok|Нет собственного окна|Nema sopstvenog termina
Wirksame Einschränkungen|Effective restrictions|Restricciones efectivas|Restrictions effectives|Geçerli kısıtlamalar|Действующие ограничения|Važeća ograničenja
Wochentage (UTC)|Weekdays (UTC)|Días de la semana (UTC)|Jours de la semaine (UTC)|Haftanın günleri (UTC)|Дни недели (UTC)|Dani u nedelji (UTC)
Beginn (UTC)|Start (UTC)|Inicio (UTC)|Début (UTC)|Başlangıç (UTC)|Начало (UTC)|Početak (UTC)
Dauer (Minuten)|Duration (minutes)|Duración (minutos)|Durée (minutes)|Süre (dakika)|Длительность (минуты)|Trajanje (minuti)
Wartungsfenster speichern|Save maintenance window|Guardar ventana|Enregistrer la fenêtre|Bakım penceresini kaydet|Сохранить окно|Sačuvaj termin
Geplanter Beginn (UTC, optional)|Scheduled start (UTC, optional)|Inicio programado (UTC, opcional)|Début planifié (UTC, facultatif)|Planlanan başlangıç (UTC, isteğe bağlı)|Запланированное начало (UTC, необязательно)|Planirani početak (UTC, opciono)
Frühester Start|Earliest start|Inicio más temprano|Début au plus tôt|En erken başlangıç|Самое раннее начало|Najraniji početak
Ablauf|Expiry|Vencimiento|Expiration|Sona erme|Истечение|Istek
Mo|Mon|Lun|Lun|Pzt|Пн|Pon
Di|Tue|Mar|Mar|Sal|Вт|Uto
Mi|Wed|Mié|Mer|Çar|Ср|Sre
Do|Thu|Jue|Jeu|Per|Чт|Čet
Fr|Fri|Vie|Ven|Cum|Пт|Pet
Sa|Sat|Sáb|Sam|Cmt|Сб|Sub
So|Sun|Dom|Dim|Paz|Вс|Ned
Browseranalyse|Browser analysis|Análisis del navegador|Analyse navigateur|Tarayıcı analizi|Анализ в браузере|Analiza u pregledaču
Server-Vorfälle|Server incidents|Incidentes del servidor|Incidents serveur|Sunucu olayları|Инциденты сервера|Serverski incidenti
Regel-Treffer, Belege und dokumentierte Untersuchungen.|Rule matches, evidence and recorded investigations.|Coincidencias, pruebas e investigaciones documentadas.|Correspondances, preuves et enquêtes documentées.|Kural eşleşmeleri, kanıtlar ve kayıtlı incelemeler.|Совпадения правил, доказательства и расследования.|Poklapanja pravila, dokazi i evidentirane istrage.
Regel-Treffer|Rule matches|Coincidencias|Correspondances|Kural eşleşmeleri|Совпадения правил|Poklapanja pravila
Labortests|Lab tests|Pruebas de laboratorio|Tests de laboratoire|Laboratuvar testleri|Лабораторные тесты|Laboratorijski testovi
Aktive serverseitige Regeln|Active server-side rules|Reglas activas del servidor|Règles serveur actives|Etkin sunucu kuralları|Активные правила сервера|Aktivna serverska pravila
gespeicherte Treffer|Retained matches|Coincidencias guardadas|Correspondances conservées|Saklanan eşleşmeler|Сохранённые совпадения|Sačuvana poklapanja
Gemeldete Zeit|Reported time|Hora notificada|Heure signalée|Bildirilen zaman|Время сообщения|Prijavljeno vreme
Keine aktuellen Serverdaten.|No current server data.|No hay datos actuales del servidor.|Pas de données serveur actuelles.|Güncel sunucu verisi yok.|Нет актуальных данных сервера.|Nema aktuelnih serverskih podataka.
Nur gemeldete Telemetrie; kein automatischer Eingriff durch diese Engine.|Reported telemetry only; no automatic response from this engine.|Solo telemetría notificada; este motor no interviene automáticamente.|Télémétrie signalée uniquement ; aucune intervention automatique de ce moteur.|Yalnızca bildirilen telemetri; bu motor otomatik müdahale etmez.|Только полученная телеметрия; этот модуль не вмешивается автоматически.|Samo prijavljena telemetrija; ovaj modul ne interveniše automatski.
Server-Erkennungen benötigen echte PQ-Agenten. Die Browseranalyse bleibt separat verfügbar.|Server detections require real PQ agents. Browser analysis remains separate.|Las detecciones requieren agentes PQ reales. El análisis del navegador sigue separado.|Les détections serveur nécessitent de vrais agents PQ. L’analyse navigateur reste distincte.|Sunucu tespitleri gerçek PQ ajanları gerektirir. Tarayıcı analizi ayrıdır.|Для серверного обнаружения нужны PQ-агенты. Анализ в браузере доступен отдельно.|Serverska detekcija zahteva stvarne PQ agente. Analiza u pregledaču ostaje odvojena.
Sensoren & Richtlinien|Sensors & policies|Sensores y políticas|Capteurs et politiques|Sensörler ve politikalar|Датчики и политики|Senzori i politike
Überwachung der Endgeräte und wirksame Zonenrichtlinien.|Endpoint monitoring and effective zone policies.|Monitorización de dispositivos y políticas de zona efectivas.|Surveillance des appareils et politiques de zone effectives.|Uç nokta izleme ve etkin bölge politikaları.|Мониторинг устройств и действующие политики зон.|Nadzor uređaja i važeće politike zona.
Dateiaktivität|File activity|Actividad de archivos|Activité des fichiers|Dosya etkinliği|Файловая активность|Aktivnost datoteka
Prozessaktivität|Process activity|Actividad de procesos|Activité des processus|Süreç etkinliği|Активность процессов|Aktivnost procesa
TCP-Verbindungen|TCP connections|Conexiones TCP|Connexions TCP|TCP bağlantıları|TCP-соединения|TCP veze
Anmeldefehler|Login failures|Fallos de inicio de sesión|Échecs de connexion|Oturum açma hataları|Ошибки входа|Neuspele prijave
YARA-Dateiprüfung|YARA file scan|Análisis YARA|Analyse YARA|YARA dosya taraması|Проверка YARA|YARA provera
Agent-Integrität|Agent integrity|Integridad del agente|Intégrité de l’agent|Ajan bütünlüğü|Целостность агента|Integritet agenta
Referenz erfassen|Collecting reference|Capturando referencia|Collecte de référence|Referans toplanıyor|Сбор эталона|Prikupljanje reference
Lokal nicht freigegeben|Not locally authorized|Sin autorización local|Non autorisé localement|Yerel izin yok|Нет локального разрешения|Nije lokalno odobreno
Keine Sensoren freigegeben|No sensors authorized|Sin sensores autorizados|Aucun capteur autorisé|İzinli sensör yok|Нет разрешённых датчиков|Nema odobrenih senzora
Kein aktueller Bericht|No current report|Sin informe actual|Aucun rapport actuel|Güncel rapor yok|Нет текущего отчёта|Nema aktuelnog izveštaja
Aktueller Bericht|Current report|Informe actual|Rapport actuel|Güncel rapor|Текущий отчёт|Aktuelni izveštaj
Wirksame Sensoren|Effective sensors|Sensores efectivos|Capteurs effectifs|Etkin sensörler|Действующие датчики|Važeći senzori
Eigene Einschränkung|Custom restriction|Restricción propia|Restriction spécifique|Özel kısıtlama|Своё ограничение|Sopstveno ograničenje
Übernehmen|Inherit|Heredar|Hériter|Devral|Наследовать|Nasledi
Sicherheitsrichtlinie|Security policy|Política de seguridad|Politique de sécurité|Güvenlik politikası|Политика безопасности|Bezbednosna politika
Zonenrichtlinie|Zone policy|Política de zona|Politique de zone|Bölge politikası|Политика зоны|Politika zone
Sensorstatus der Geräte|Device sensor status|Estado de sensores|État des capteurs|Cihaz sensör durumu|Состояние датчиков|Status senzora uređaja
Richtlinie speichern|Save policy|Guardar política|Enregistrer la politique|Politikayı kaydet|Сохранить политику|Sačuvaj politiku
Sensoren benötigen einen echten PQ-Agenten.|Sensors require a real PQ agent.|Los sensores requieren un agente PQ real.|Les capteurs nécessitent un vrai agent PQ.|Sensörler gerçek bir PQ ajanı gerektirir.|Датчикам нужен реальный PQ-агент.|Senzori zahtevaju pravi PQ agent.`);
 add(`Geräterisiko|Device risk|Riesgo del dispositivo|Risque de l’appareil|Cihaz riski|Риск устройства|Rizik uređaja
Keine aktuelle Evidenz|No current evidence|Sin evidencia actual|Aucune preuve actuelle|Güncel kanıt yok|Нет актуальных свидетельств|Nema trenutnih dokaza
Priorität aus offenen Befunden der letzten 24 Stunden; kein Nachweis eines sicheren Geräts.|Priority from open findings in the last 24 hours; not proof that a device is safe.|Prioridad de hallazgos abiertos de las últimas 24 horas; no demuestra que el dispositivo sea seguro.|Priorité des constats ouverts des dernières 24 heures ; ne prouve pas que l’appareil est sûr.|Son 24 saatteki açık bulguların önceliği; cihazın güvenli olduğunun kanıtı değildir.|Приоритет по открытым результатам за 24 часа; не доказательство безопасности устройства.|Prioritet otvorenih nalaza u poslednja 24 sata; nije dokaz bezbednosti uređaja.
Quellen|Sources|Fuentes|Sources|Kaynaklar|Источники|Izvori
Zusammenhänge & Empfehlungen|Correlations & recommendations|Correlaciones y recomendaciones|Corrélations et recommandations|İlişkiler ve öneriler|Связи и рекомендации|Veze i preporuke
Quellen auswählen, um die zugehörigen Belege zu sehen.|Select sources to view related evidence.|Elige fuentes para ver las evidencias relacionadas.|Sélectionnez des sources pour voir les éléments associés.|İlgili kanıtları görmek için kaynak seçin.|Выберите источники для просмотра доказательств.|Izaberite izvore za prikaz povezanih dokaza.
Zeitlich gruppiert, keine bewiesene Kausalität.|Grouped by time, no proven causation.|Agrupado por hora, sin causalidad demostrada.|Regroupé dans le temps, sans causalité prouvée.|Zamana göre gruplandırılmış, nedensellik kanıtlanmamıştır.|Группировка по времени, причинность не доказана.|Grupisano po vremenu, uzročnost nije dokazana.
Aktueller Einzelwert|Current single-source score|Valor actual de una fuente|Score actuel d’une source|Güncel tek kaynak puanı|Текущая оценка одного источника|Trenutni rezultat pojedinačnog izvora
Quellenbonus|Source bonus|Bonificación de fuentes|Bonus de sources|Kaynak bonusu|Бонус источников|Bonus izvora
Halbwertszeit|Half-life|Semivida|Demi-vie|Yarı ömür|Период полураспада|Poluživot
Mehrere Quellen können die Priorität erhöhen. Wiederholungen derselben Quelle werden nicht addiert.|Multiple sources can raise priority. Repeats from one source do not add up.|Varias fuentes pueden aumentar la prioridad. Las repeticiones de una fuente no se suman.|Plusieurs sources peuvent augmenter la priorité. Les répétitions d’une source ne s’additionnent pas.|Birden çok kaynak önceliği artırabilir. Tek kaynağın tekrarları toplanmaz.|Несколько источников могут повысить приоритет. Повторы одного источника не суммируются.|Više izvora može povećati prioritet. Ponavljanja jednog izvora se ne sabiraju.
Empfohlene Prüfungen|Recommended checks|Comprobaciones recomendadas|Vérifications recommandées|Önerilen kontroller|Рекомендуемые проверки|Preporučene provere
Endpunktbefunde und Scannerstatus prüfen.|Review endpoint findings and scanner status.|Revisa los hallazgos del dispositivo y el escáner.|Vérifiez les constats et l’état du scanner.|Uç nokta bulgularını ve tarayıcı durumunu inceleyin.|Проверьте результаты и статус сканера.|Proverite nalaze uređaja i status skenera.
Anmeldungen und Kontorichtlinien prüfen.|Review sign-ins and account policies.|Revisa los inicios de sesión y las políticas de cuenta.|Vérifiez les connexions et les politiques des comptes.|Oturum açma ve hesap ilkelerini inceleyin.|Проверьте входы и политики учётных записей.|Proverite prijave i pravila naloga.
Verbindungs- und DLP-Meldungen prüfen.|Review connection and DLP alerts.|Revisa las alertas de conexión y DLP.|Vérifiez les alertes réseau et DLP.|Bağlantı ve DLP uyarılarını inceleyin.|Проверьте сетевые и DLP-уведомления.|Proverite upozorenja o vezama i DLP.
Cloud-Zugriffsrichtlinien prüfen.|Review cloud access policies.|Revisa las políticas de acceso a la nube.|Vérifiez les politiques d’accès au cloud.|Bulut erişim ilkelerini inceleyin.|Проверьте политики доступа к облаку.|Proverite pravila pristupa oblaku.
KI-Gateway-Richtlinien und gemeldete Entscheidungen prüfen.|Review AI gateway policies and reported decisions.|Revisa las políticas de la puerta de enlace de IA y las decisiones notificadas.|Vérifiez les politiques de la passerelle IA et les décisions signalées.|YZ ağ geçidi ilkelerini ve bildirilen kararları inceleyin.|Проверьте политики ИИ-шлюза и сообщённые решения.|Proverite politike AI prolaza i prijavljene odluke.
Alle Belege|All evidence|Todas las evidencias|Tous les éléments|Tüm kanıtlar|Все доказательства|Svi dokazi`);
 add(`Gelernte Referenz|Learned reference|Referencia aprendida|Référence apprise|Öğrenilen referans|Обученный эталон|Naučena referenca
Gateway-Entscheidung|Gateway decision|Decisión de la puerta de enlace|Décision de la passerelle|Ağ geçidi kararı|Решение шлюза|Odluka prolaza
Markiert|Flagged|Marcado|Signalé|İşaretlendi|Отмечено|Označeno
Erlaubt|Allowed|Permitido|Autorisé|İzin verildi|Разрешено|Dozvoljeno
Operationen|Operations|Operaciones|Opérations|İşlemler|Операции|Operacije`);
 add(`ARBEITSBEREICH|WORKSPACE|ESPACIO DE TRABAJO|ESPACE DE TRAVAIL|ÇALIŞMA ALANI|РАБОЧАЯ ОБЛАСТЬ|RADNI PROSTOR
INFRASTRUKTUR|INFRASTRUCTURE|INFRAESTRUCTURA|INFRASTRUCTURE|ALTYAPI|ИНФРАСТРУКТУРА|INFRASTRUKTURA
Live-Monitoring|Live monitoring|Monitorización en directo|Surveillance en direct|Canlı izleme|Мониторинг в реальном времени|Praćenje uživo
Gerätestatus|Device status|Estado de dispositivos|État des appareils|Cihaz durumu|Состояние устройств|Status uređaja
Sicherheitslage|Security posture|Estado de seguridad|État de sécurité|Güvenlik durumu|Состояние безопасности|Stanje bezbednosti
Dashboard anpassen|Customize dashboard|Personalizar panel|Personnaliser le tableau de bord|Paneli özelleştir|Настроить панель|Prilagodi kontrolnu tablu
Deine Sicherheitslage im Überblick.|Your security posture at a glance.|Tu estado de seguridad de un vistazo.|Votre état de sécurité en un coup d’œil.|Güvenlik durumunu bir bakışta gör.|Обзор вашей безопасности.|Pregled vašeg stanja bezbednosti.
Automatisch alle 10 Sekunden|Automatically every 10 seconds|Automáticamente cada 10 segundos|Toutes les 10 secondes|Her 10 saniyede otomatik|Автоматически каждые 10 секунд|Automatski svakih 10 sekundi
Messwerte werden geladen …|Loading measurements …|Cargando mediciones …|Chargement des mesures …|Ölçümler yükleniyor …|Загрузка измерений …|Učitavanje merenja …
Live-Monitoring benötigt einen verbundenen Server.|Live monitoring requires a connected server.|La monitorización en directo requiere un servidor conectado.|La surveillance en direct nécessite un serveur connecté.|Canlı izleme bağlı bir sunucu gerektirir.|Для мониторинга нужен подключённый сервер.|Praćenje uživo zahteva povezan server.
Keine Agentenmessungen im gewählten Zeitraum.|No agent measurements in the selected period.|No hay mediciones de agentes en el periodo elegido.|Aucune mesure d’agent sur la période choisie.|Seçilen dönemde ajan ölçümü yok.|Нет измерений агентов за выбранный период.|Nema merenja agenata u odabranom periodu.
Es werden keine künstlichen Messwerte erzeugt.|No artificial measurements are generated.|No se crean mediciones artificiales.|Aucune mesure artificielle n’est générée.|Yapay ölçüm üretilmez.|Искусственные измерения не создаются.|Veštačka merenja se ne generišu.
CPU-, RAM- und Speicherplatzauslastung der letzten 30 Minuten|CPU, RAM and disk usage in the last 30 minutes|Uso de CPU, RAM y disco de los últimos 30 minutos|Utilisation CPU, RAM et disque sur les 30 dernières minutes|Son 30 dakikada CPU, RAM ve disk kullanımı|Загрузка CPU, ОЗУ и диска за последние 30 минут|Upotreba CPU-a, RAM-a i diska u poslednjih 30 minuta
Agentenmessungen|Agent measurements|Mediciones de agentes|Mesures des agents|Ajan ölçümleri|Измерения агентов|Merenja agenata
Letzte Messung|Last measurement|Última medición|Dernière mesure|Son ölçüm|Последнее измерение|Poslednje merenje
30 Minuten · Mittelwert je Minute|30 minutes · mean per minute|30 minutos · media por minuto|30 minutes · moyenne par minute|30 dakika · dakika başına ortalama|30 минут · среднее за минуту|30 minuta · prosek po minutu
Geräte mit Messwerten|Devices with measurements|Dispositivos con mediciones|Appareils avec mesures|Ölçümü olan cihazlar|Устройства с измерениями|Uređaji sa merenjima
Im gewählten Bereich|In selected scope|En el ámbito elegido|Dans le périmètre choisi|Seçilen kapsamda|В выбранной области|U izabranom opsegu
Letzte 90 Sekunden|Last 90 seconds|Últimos 90 segundos|90 dernières secondes|Son 90 saniye|Последние 90 секунд|Poslednjih 90 sekundi
Keine aktuelle Verbindung|No current connection|Sin conexión actual|Aucune connexion actuelle|Güncel bağlantı yok|Нет текущего подключения|Nema trenutne veze
Vom Agent gemeldet|Reported by agent|Notificado por agente|Signalé par l’agent|Ajan tarafından bildirildi|Сообщено агентом|Prijavio agent
Geräte anzeigen|View devices|Ver dispositivos|Afficher les appareils|Cihazları göster|Показать устройства|Prikaži uređaje
Offene Server-Vorfälle|Open server incidents|Incidentes de servidor abiertos|Incidents serveur ouverts|Açık sunucu olayları|Открытые инциденты сервера|Otvoreni serverski incidenti
Gespeicherte Hinweise|Stored indicators|Indicadores almacenados|Indicateurs enregistrés|Kaydedilen göstergeler|Сохранённые индикаторы|Sačuvani pokazatelji
Höchstes Fallrisiko|Highest case risk|Mayor riesgo de incidente|Risque d’incident maximal|En yüksek olay riski|Наибольший риск инцидента|Najveći rizik incidenta
Heuristik, nicht Wahrscheinlichkeit|Heuristic, not probability|Heurística, no probabilidad|Heuristique, pas une probabilité|Sezgisel, olasılık değil|Эвристика, не вероятность|Heuristika, ne verovatnoća
Ereignisse (30 min)|Events (30 min)|Eventos (30 min)|Événements (30 min)|Olaylar (30 dk)|События (30 мин)|Događaji (30 min)
Servereingänge|Server receipts|Recepciones del servidor|Réceptions serveur|Sunucu girişleri|Поступления на сервер|Prijemi servera
Module auswählen und Reihenfolge ändern.|Choose modules and change their order.|Elige módulos y cambia su orden.|Choisissez les modules et leur ordre.|Modülleri ve sırasını seç.|Выберите модули и их порядок.|Odaberi module i njihov redosled.
Keine Module ausgewählt.|No modules selected.|No hay módulos seleccionados.|Aucun module sélectionné.|Modül seçilmedi.|Модули не выбраны.|Nije izabran nijedan modul.
Nach oben|Move up|Subir|Monter|Yukarı taşı|Вверх|Pomeri gore
Nach unten|Move down|Bajar|Descendre|Aşağı taşı|Вниз|Pomeri dole
Standard wiederherstellen|Restore defaults|Restaurar valores iniciales|Rétablir les valeurs par défaut|Varsayılanları geri yükle|Восстановить по умолчанию|Vrati podrazumevano
Browseranalyse · 24 Stunden bis zum jüngsten Ereignis|Browser analysis · 24 hours to latest event|Análisis local · 24 h hasta último evento|Analyse navigateur · 24 h jusqu’au dernier événement|Tarayıcı analizi · son olaya kadar 24 saat|Анализ браузера · 24 ч до последнего события|Analiza pregledača · 24 h do poslednjeg događaja
Browseranalyse · Nach Risiko sortiert|Browser analysis · sorted by risk|Análisis local · ordenado por riesgo|Analyse navigateur · tri par risque|Tarayıcı analizi · riske göre sıralı|Анализ браузера · по риску|Analiza pregledača · po riziku
Quellen mit Modell|Sources with model|Fuentes con modelo|Sources avec modèle|Modeli olan kaynaklar|Источники с моделью|Izvori sa modelom
Update-Kandidat|Update candidate|Actualización candidata|Mise à jour candidate|Güncelleme adayı|Кандидат обновления|Kandidat za ažuriranje
Update-Kandidaten|Update candidates|Actualizaciones candidatas|Mises à jour candidates|Güncelleme adayları|Кандидаты обновлений|Kandidati za ažuriranje
Alle Plattformen|All platforms|Todas las plataformas|Toutes les plateformes|Tüm platformlar|Все платформы|Sve platforme
Nur explizit gemeldete Pakete, Windows-Programme und macOS-Paketbelege. Update-Kandidaten stammen aus lokalen APT-Daten; sie sind keine bestätigten Sicherheitsupdates.|Only explicitly reported packages, Windows programs and macOS receipts. Local APT candidates are not confirmed security updates.|Solo paquetes, programas Windows y recibos macOS declarados. Los candidatos APT locales no son actualizaciones de seguridad confirmadas.|Uniquement les paquets, programmes Windows et reçus macOS signalés. Les candidats APT locaux ne sont pas des mises à jour de sécurité confirmées.|Yalnızca bildirilen paketler, Windows programları ve macOS makbuzları. Yerel APT adayları doğrulanmış güvenlik güncellemeleri değildir.|Только явно сообщённые пакеты, программы Windows и квитанции macOS. Кандидаты APT не подтверждённые обновления безопасности.|Samo prijavljeni paketi, Windows programi i macOS potvrde. Lokalni APT kandidati nisu potvrđena bezbednosna ažuriranja.
Bis zu 300 Debian- und 300 weitere Einträge. Kein Treffer bedeutet nicht, dass die Software sicher ist.|Up to 300 Debian and 300 other entries. No match does not establish safety.|Hasta 300 entradas Debian y 300 adicionales. Sin coincidencias no garantiza seguridad.|Jusqu’à 300 entrées Debian et 300 autres. Aucune correspondance ne garantit la sécurité.|En fazla 300 Debian ve 300 diğer kayıt. Eşleşme olmaması güvenliği kanıtlamaz.|До 300 записей Debian и 300 других. Нет совпадений — не гарантия безопасности.|Do 300 Debian i 300 drugih stavki. Nema poklapanja ne garantuje bezbednost.
Hinweise im Dashboard und optional per E-Mail. Keine automatische Geräteaktion.|Dashboard notices and optional email. No automatic device action.|Avisos en el panel y por correo opcional. Sin acciones automáticas.|Alertes sur le tableau de bord et e-mail facultatif. Aucune action automatique.|Panel bildirimleri ve isteğe bağlı e-posta. Otomatik cihaz işlemi yok.|Уведомления на панели и опционально по почте. Без автоматических действий.|Obaveštenja na tabli i opciono e-poštom. Bez automatske radnje.
E-Mail-Sicherheitshinweise|Email security notices|Avisos de seguridad por correo|Alertes de sécurité par e-mail|E-posta güvenlik bildirimleri|Уведомления безопасности по почте|Bezbednosna obaveštenja e-poštom
Mail-Relay nicht konfiguriert|Mail relay not configured|Relé de correo no configurado|Relais mail non configuré|Posta aktarıcısı yapılandırılmadı|Почтовый ретранслятор не настроен|Mail relej nije podešen
Mail-Relay nicht verfügbar|Mail relay unavailable|Relé de correo no disponible|Relais mail indisponible|Posta aktarıcısı kullanılamıyor|Почтовый ретранслятор недоступен|Mail relej nije dostupan
An lokalen Mail-Relay übergeben|Handed to local mail relay|Entregado al relé local|Transmis au relais mail local|Yerel posta aktarıcısına iletildi|Передано локальному ретранслятору|Predato lokalnom mail releju
Keine Hinweise zum Versand|No indicators to send|Sin indicadores para enviar|Aucun indicateur à envoyer|Gönderilecek gösterge yok|Нет индикаторов для отправки|Nema pokazatelja za slanje
PDF / Drucken|PDF / Print|PDF / Imprimir|PDF / Imprimer|PDF / Yazdır|PDF / Печать|PDF / Štampa
Sicherheitsbericht|Security report|Informe de seguridad|Rapport de sécurité|Güvenlik raporu|Отчёт безопасности|Bezbednosni izveštaj
Berechtigte ausgewählte Zonen|Authorized selected zones|Zonas seleccionadas autorizadas|Zones autorisées sélectionnées|Yetkili seçili bölgeler|Выбранные разрешённые зоны|Izabrane ovlašćene zone
Hinweise sind keine bestätigten Angriffe. Fehlende Treffer sind kein Sicherheitsnachweis.|Indicators are not confirmed attacks. No match is not proof of safety.|Los indicadores no son ataques confirmados. Sin coincidencias no demuestra seguridad.|Les indicateurs ne sont pas des attaques confirmées. Aucune correspondance ne prouve la sécurité.|Göstergeler doğrulanmış saldırılar değildir. Eşleşme olmaması güvenliği kanıtlamaz.|Индикаторы не подтверждённые атаки. Отсутствие совпадений не доказывает безопасность.|Pokazatelji nisu potvrđeni napadi. Nema poklapanja nije dokaz bezbednosti.
Software-CVE|Software CVE|CVE de software|CVE logiciel|Yazılım CVE|CVE ПО|Softverski CVE`);
 add(`Manuell importierte Listen je Zone; KEV optional im Sicherheitscenter.|Manually imported lists per zone; optional KEV in Security center.|Listas importadas por zona; KEV opcional en el centro de seguridad.|Listes importées par zone ; KEV en option dans le centre de sécurité.|Bölge başına içe aktarılan listeler; KEV güvenlik merkezinde isteğe bağlı.|Импортированные списки по зонам; KEV опционально в центре безопасности.|Uvezene liste po zonama; KEV po izboru u centru za bezbednost.
Sicherheitscenter|Security center|Centro de seguridad|Centre de sécurité|Güvenlik merkezi|Центр безопасности|Centar za bezbednost
Softwareinventar, Schwachstellen und automatische Aufgaben.|Software inventory, vulnerabilities and scheduled jobs.|Inventario de software, vulnerabilidades y tareas programadas.|Inventaire logiciel, vulnérabilités et tâches planifiées.|Yazılım envanteri, güvenlik açıkları ve zamanlanmış görevler.|Инвентаризация ПО, уязвимости и задачи по расписанию.|Inventar softvera, ranjivosti i zakazani zadaci.
CISA KEV aktualisieren|Update CISA KEV|Actualizar CISA KEV|Actualiser CISA KEV|CISA KEV güncelle|Обновить CISA KEV|Ažuriraj CISA KEV
Sicherheitsbericht erstellen|Create security report|Crear informe de seguridad|Créer un rapport de sécurité|Güvenlik raporu oluştur|Создать отчёт безопасности|Napravi bezbednosni izveštaj
Softwarepakete|Software packages|Paquetes de software|Paquets logiciels|Yazılım paketleri|Пакеты ПО|Softverski paketi
Softwarepaket|Software package|Paquete de software|Paquet logiciel|Yazılım paketi|Пакет ПО|Softverski paket
Mögliche Schwachstellen|Potential vulnerabilities|Posibles vulnerabilidades|Vulnérabilités potentielles|Olası güvenlik açıkları|Возможные уязвимости|Moguće ranjivosti
Veraltete Daten|Stale data|Datos desactualizados|Données obsolètes|Eski veriler|Устаревшие данные|Zastareli podaci
Benachrichtigungen|Notifications|Notificaciones|Notifications|Bildirimler|Уведомления|Obaveštenja
Nur Hinweise im Dashboard. Keine automatische Geräteaktion.|Dashboard notices only. No automatic device action.|Avisos solo en el panel. Sin acciones automáticas en dispositivos.|Alertes dans le tableau de bord uniquement. Aucune action automatique sur les appareils.|Yalnızca panel bildirimleri. Otomatik cihaz işlemi yok.|Только уведомления на панели. Без автоматических действий на устройствах.|Samo obaveštenja na panelu. Bez automatskih radnji na uređajima.
Priorisierte Schwachstellenhinweise|Prioritized vulnerability indicators|Indicadores de vulnerabilidad priorizados|Indicateurs de vulnérabilité prioritaires|Öncelikli güvenlik açığı göstergeleri|Приоритетные признаки уязвимостей|Prioritetni pokazatelji ranjivosti
Keine aktuellen Hinweise.|No current notices.|No hay avisos actuales.|Aucune alerte actuelle.|Güncel bildirim yok.|Нет текущих уведомлений.|Nema aktuelnih obaveštenja.
Softwareinventar|Software inventory|Inventario de software|Inventaire logiciel|Yazılım envanteri|Инвентаризация ПО|Inventar softvera
Nur gemeldete Debian-Quellpakete. Keine vollständige Inventarisierung. Nach 7 Tagen oder nach einer Änderung der Beratungsliste gelten Daten als veraltet.|Reported Debian source packages only. Not a complete inventory. Data is stale after 7 days or an advisory-list change.|Solo paquetes fuente Debian declarados. No es un inventario completo. Los datos caducan tras 7 días o un cambio en la lista de avisos.|Paquets source Debian signalés uniquement. Inventaire incomplet. Données obsolètes après 7 jours ou une modification des avis.|Yalnızca bildirilen Debian kaynak paketleri. Tam envanter değildir. Veriler 7 gün veya danışma listesi değişikliği sonrası eskir.|Только сообщённые исходные пакеты Debian. Инвентарь неполный. Данные устаревают через 7 дней или после изменения списка рекомендаций.|Samo prijavljeni Debian izvorni paketi. Inventar nije potpun. Podaci zastarevaju posle 7 dana ili promene liste upozorenja.
Paket oder CVE suchen|Search package or CVE|Buscar paquete o CVE|Rechercher un paquet ou un CVE|Paket veya CVE ara|Поиск пакета или CVE|Pretraži paket ili CVE
Nur aktuelle Schwachstellenhinweise|Current vulnerability indicators only|Solo indicadores actuales de vulnerabilidad|Indicateurs de vulnérabilité actuels uniquement|Yalnızca güncel güvenlik açığı göstergeleri|Только актуальные признаки уязвимостей|Samo aktuelni pokazatelji ranjivosti
Bis zu 300 Einträge in der Ansicht. Kein Treffer bedeutet nicht, dass die Software sicher ist.|Up to 300 displayed entries. No match does not establish safety.|Hasta 300 entradas visibles. No encontrar coincidencias no garantiza seguridad.|Jusqu’à 300 entrées affichées. L’absence de correspondance ne garantit pas la sécurité.|Görünümde en fazla 300 kayıt. Eşleşme olmaması güvenli olduğu anlamına gelmez.|До 300 записей. Отсутствие совпадений не гарантирует безопасность.|Do 300 prikazanih stavki. Nedostatak poklapanja ne garantuje bezbednost.
Kein Listenabgleich|No list match|Sin coincidencias|Aucune correspondance|Liste eşleşmesi yok|Нет совпадения со списком|Nema poklapanja sa listom
Keine passenden Einträge.|No matching entries.|No hay entradas coincidentes.|Aucune entrée correspondante.|Eşleşen kayıt yok.|Нет подходящих записей.|Nema odgovarajućih stavki.
Automatisierung|Automation|Automatización|Automatisation|Otomasyon|Автоматизация|Automatizacija
Aufgaben sind je Zone standardmäßig deaktiviert. KEV ruft ausschließlich den öffentlichen CISA-Katalog ab; keine Kundendaten werden übermittelt.|Jobs are disabled by default per zone. KEV fetches only the public CISA catalog; no customer data is sent.|Las tareas están desactivadas por defecto en cada zona. KEV solo consulta el catálogo público CISA; no envía datos de clientes.|Tâches désactivées par défaut par zone. KEV consulte uniquement le catalogue public CISA sans envoyer de données client.|Görevler bölge başına varsayılan olarak kapalıdır. KEV yalnızca açık CISA kataloğunu alır; müşteri verileri gönderilmez.|Задачи по умолчанию отключены в каждой зоне. KEV получает только публичный каталог CISA; данные клиентов не передаются.|Zadaci su podrazumevano isključeni po zoni. KEV preuzima samo javni CISA katalog; podaci korisnika se ne šalju.
Aufgabe|Job|Tarea|Tâche|Görev|Задача|Zadatak
Intervall|Interval|Intervalo|Intervalle|Aralık|Интервал|Interval
Letzter Lauf|Last run|Última ejecución|Dernière exécution|Son çalışma|Последний запуск|Poslednje izvršenje
Nächster Lauf|Next run|Próxima ejecución|Prochaine exécution|Sonraki çalışma|Следующий запуск|Sledeće izvršenje
Aufgabe konfigurieren|Configure job|Configurar tarea|Configurer la tâche|Görevi yapılandır|Настроить задачу|Podesi zadatak
Zeitsteuerung benötigt einen installierten PQ-Server.|Scheduling requires an installed PQ server.|La programación requiere un servidor PQ instalado.|La planification nécessite un serveur PQ installé.|Zamanlama kurulu PQ sunucusu gerektirir.|Для расписания требуется установленный PQ-сервер.|Zakazivanje zahteva instaliran PQ server.
Aufgabenverlauf & Berichte|Job history & reports|Historial de tareas e informes|Historique des tâches et rapports|Görev geçmişi ve raporlar|История задач и отчёты|Istorija zadataka i izveštaji
Letzte 100 gespeicherte Läufe; Berichte enthalten Zonenkennzahlen der letzten 24 Stunden.|Latest 100 stored runs; reports contain 24-hour zone metrics.|Últimas 100 ejecuciones guardadas; informes con métricas de zona de 24 horas.|100 dernières exécutions enregistrées ; rapports avec indicateurs de zone sur 24 heures.|Son 100 kayıtlı çalışma; raporlar 24 saatlik bölge ölçümleri içerir.|Последние 100 запусков; отчёты содержат показатели зоны за 24 часа.|Poslednjih 100 sačuvanih izvršenja; izveštaji sadrže metrike zone za 24 sata.
Katalog nicht verfügbar|Catalog unavailable|Catálogo no disponible|Catalogue indisponible|Katalog kullanılamıyor|Каталог недоступен|Katalog nije dostupan
Veraltet|Stale|Desactualizado|Obsolète|Eski|Устарело|Zastarelo`);
 add(`Integrationen|Integrations|Integraciones|Intégrations|Entegrasyonlar|Интеграции|Integracije
Externe Sicherheitsdaten, lokale Bedrohungslisten und Zonenberichte.|External security data, local threat lists and zone reports.|Datos de seguridad externos, listas locales de amenazas e informes por zona.|Données de sécurité externes, listes locales de menaces et rapports par zone.|Harici güvenlik verileri, yerel tehdit listeleri ve bölge raporları.|Внешние данные безопасности, локальные списки угроз и отчёты по зонам.|Spoljni bezbednosni podaci, lokalne liste pretnji i izveštaji po zonama.
Integrationen benötigen einen installierten PQ-Server.|Integrations require an installed PQ server.|Las integraciones requieren un servidor PQ instalado.|Les intégrations nécessitent un serveur PQ installé.|Entegrasyonlar kurulu bir PQ sunucusu gerektirir.|Для интеграций нужен установленный PQ-сервер.|Integracije zahtevaju instaliran PQ server.
Collector-Profil|Collector profile|Perfil del colector|Profil du collecteur|Toplayıcı profili|Профиль коллектора|Profil sakupljača
Der Token wird nur einmal angezeigt. Datei geschützt speichern.|The token is shown only once. Store the file securely.|El token solo se muestra una vez. Guarda el archivo de forma segura.|Le jeton ne s’affiche qu’une fois. Conservez le fichier en sécurité.|Belirteç yalnızca bir kez gösterilir. Dosyayı güvenli saklayın.|Токен показывается один раз. Храните файл в защищённом месте.|Token se prikazuje samo jednom. Čuvajte datoteku bezbedno.
Profil herunterladen|Download profile|Descargar perfil|Télécharger le profil|Profili indir|Скачать профиль|Preuzmi profil
Befunde (24 h)|Findings (24 h)|Hallazgos (24 h)|Constats (24 h)|Bulgular (24 s)|Результаты (24 ч)|Nalazi (24 h)
Übertragungen (24 h)|Submissions (24 h)|Envíos (24 h)|Envois (24 h)|Gönderimler (24 s)|Отправки (24 ч)|Slanja (24 h)
Nur Telemetrie, keine Fernsteuerung.|Telemetry only, no remote control.|Solo telemetría, sin control remoto.|Télémétrie uniquement, sans contrôle distant.|Yalnızca telemetri, uzaktan kontrol yok.|Только телеметрия, без удалённого управления.|Samo telemetrija, bez daljinskog upravljanja.
Datenquelle hinzufügen|Add data source|Añadir fuente de datos|Ajouter une source de données|Veri kaynağı ekle|Добавить источник данных|Dodaj izvor podataka
Token verwalten|Manage token|Gestionar token|Gérer le jeton|Belirteci yönet|Управление токеном|Upravljaj tokenom
Token erneuern|Rotate token|Renovar token|Renouveler le jeton|Belirteci yenile|Обновить токен|Obnovi token
Bedrohungslisten|Threat lists|Listas de amenazas|Listes de menaces|Tehdit listeleri|Списки угроз|Liste pretnji
Manuell geprüfte Listen; je Zone, ohne externe Abfragen.|Manually reviewed lists; per zone, without external queries.|Listas revisadas manualmente por zona, sin consultas externas.|Listes vérifiées manuellement par zone, sans requêtes externes.|Elle incelenen listeler; bölge başına, dış sorgu yok.|Вручную проверенные списки по зонам, без внешних запросов.|Ručno pregledane liste po zonama, bez spoljnih upita.
Liste ersetzen|Replace list|Reemplazar lista|Remplacer la liste|Listeyi değiştir|Заменить список|Zameni listu
Ersetzt alle drei Listen der gewählten Zone.|Replaces all three lists in the selected zone.|Reemplaza las tres listas de la zona seleccionada.|Remplace les trois listes de la zone sélectionnée.|Seçilen bölgedeki üç listeyi değiştirir.|Заменяет все три списка выбранной зоны.|Zamenjuje sve tri liste izabrane zone.
Externe Befunde|External findings|Hallazgos externos|Constats externes|Harici bulgular|Внешние результаты|Spoljni nalazi
Gemeldete Hinweise, keine bestätigten Angriffe. Bis zu 300 gespeicherte Befunde.|Reported indicators, not confirmed attacks. Up to 300 retained findings.|Indicios notificados, no ataques confirmados. Hasta 300 hallazgos guardados.|Indications signalées, pas des attaques confirmées. Jusqu’à 300 constats conservés.|Bildirilen göstergeler, doğrulanmış saldırılar değil. En fazla 300 bulgu.|Сообщённые признаки, не подтверждённые атаки. До 300 сохранённых результатов.|Prijavljeni pokazatelji, ne potvrđeni napadi. Do 300 sačuvanih nalaza.
Zonenbericht|Zone report|Informe por zona|Rapport de zone|Bölge raporu|Отчёт по зоне|Izveštaj zone
Gespeicherte Übertragungen und Befunde der letzten 24 Stunden.|Retained submissions and findings from the last 24 hours.|Envíos y hallazgos guardados de las últimas 24 horas.|Envois et constats conservés des dernières 24 heures.|Son 24 saatte saklanan gönderimler ve bulgular.|Сохранённые отправки и результаты за последние 24 часа.|Sačuvana slanja i nalazi u poslednja 24 sata.
JSON exportieren|Export JSON|Exportar JSON|Exporter JSON|JSON dışa aktar|Экспорт JSON|Izvezi JSON
Übertragungen|Submissions|Envíos|Envois|Gönderimler|Отправки|Slanja
Befunde|Findings|Hallazgos|Constats|Bulgular|Результаты|Nalazi
Mögliche Schwachstelle|Potential vulnerability|Posible vulnerabilidad|Vulnérabilité potentielle|Olası güvenlik açığı|Возможная уязвимость|Moguća ranjivost
Kritischer Syslog-Status|Critical syslog status|Estado crítico de syslog|État syslog critique|Kritik syslog durumu|Критическое состояние syslog|Kritično stanje syslog
IOC-Übereinstimmung|IOC match|Coincidencia IOC|Correspondance IOC|IOC eşleşmesi|Совпадение IOC|IOC poklapanje`);
 const lang=()=>personal||region.language;
 const locale=()=>lang()==='sr'?'sr-Latn-'+region.country:lang()+'-'+region.country;
 function t(s){const i=languages.findIndex(x=>x[0]===lang());return i>0?(glossary.get(s)?.[i-1]||s):s}
 function h(s){return String(t(s)??'').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]))}
 const escape=s=>String(s??'').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
 function format(d,options){try{return new Intl.DateTimeFormat(locale(),{timeZone:region.timezone,...options}).format(new Date(d))}catch{return '–'}}
 const dateTime=d=>format(d,{dateStyle:region.date_style,timeStyle:'short',hourCycle:region.hour_cycle});
 const dateOnly=d=>format(d,{dateStyle:region.date_style});
 const timeOnly=(d,seconds=false)=>format(d,{hour:'2-digit',minute:'2-digit',...(seconds?{second:'2-digit'}:{}),hourCycle:region.hour_cycle});
 const number=n=>new Intl.NumberFormat(locale()).format(n);
 const flag=r=>Array.from(r).map(x=>String.fromCodePoint(127397+x.charCodeAt(0))).join('');
 function countryName(r){try{return new Intl.DisplayNames([locale()],{type:'region'}).of(r)||r}catch{return r}}
 function apply(root=document){
  if(!root.querySelectorAll)return;
  for(const el of root.querySelectorAll('[data-i18n]')){const value=t(el.dataset.i18n);if(el.textContent!==value)el.textContent=value}
  for(const el of root.querySelectorAll('[data-i18n-placeholder]'))el.setAttribute('placeholder',t(el.dataset.i18nPlaceholder));
  for(const el of root.querySelectorAll('[data-i18n-aria]'))el.setAttribute('aria-label',t(el.dataset.i18nAria));
  if(document.documentElement)document.documentElement.lang=locale();
 }
 add(`Patch-Übersicht|Patch overview|Resumen de parches|Vue des correctifs|Yama özeti|Обзор исправлений|Pregled zakrpa
Agent-Versionen|Agent versions|Versiones de agentes|Versions des agents|Ajan sürümleri|Версии агентов|Verzije agenata
Standorte & Zonen|Sites & zones|Sedes y zonas|Sites et zones|Konumlar ve bölgeler|Объекты и зоны|Lokacije i zone
30 Minuten|30 minutes|30 minutos|30 minutes|30 dakika|30 минут|30 minuta
24 Stunden|24 hours|24 horas|24 heures|24 saat|24 часа|24 sata
7 Tage|7 days|7 días|7 jours|7 gün|7 дней|7 dana
30 Tage|30 days|30 días|30 jours|30 gün|30 дней|30 dana
Zeitraum|Time range|Período|Période|Zaman aralığı|Период|Period
Alle Geräte|All devices|Todos los dispositivos|Tous les appareils|Tüm cihazlar|Все устройства|Svi uređaji
CPU-, RAM- und Speicherplatzauslastung|CPU, RAM and disk usage|Uso de CPU, RAM y disco|Utilisation CPU, RAM et disque|CPU, RAM ve disk kullanımı|Загрузка ЦП, ОЗУ и диска|Upotreba CPU-a, RAM-a i diska
Letztes Messintervall|Latest sample interval|Último intervalo de medición|Dernier intervalle de mesure|Son ölçüm aralığı|Последний интервал измерения|Poslednji interval merenja
Durchschnitt gemeldeter Messwerte|Average of reported samples|Promedio de las muestras informadas|Moyenne des mesures reçues|Bildirilen ölçümlerin ortalaması|Среднее полученных измерений|Prosek prijavljenih merenja
Nur erfasste Software; keine automatische Patch-Installation.|Observed software only; no automatic patch installation.|Solo software observado; sin instalación automática de parches.|Logiciels observés uniquement ; pas de correctifs automatiques.|Yalnızca gözlenen yazılım; otomatik yama kurulumu yok.|Только наблюдаемое ПО; без автоустановки исправлений.|Samo evidentirani softver; bez automatske instalacije zakrpa.
Logische Zonenstruktur, keine Netzwerkverbindungen.|Logical zone structure, not network connections.|Estructura lógica de zonas, no conexiones de red.|Structure logique des zones, pas les connexions réseau.|Mantıksal bölge yapısı, ağ bağlantıları değil.|Логическая структура зон, не сетевые соединения.|Logička struktura zona, ne mrežne veze.
Automatische Softwareinventur|Automatic software inventory|Inventario automático de software|Inventaire logiciel automatique|Otomatik yazılım envanteri|Автоматическая инвентаризация ПО|Automatski inventar softvera
Nur für freigegebene Zonen und lokal freigegebene Software. Meldung alle 6 Stunden, ohne Installation.|Approved zones and locally approved software only. Reports every 6 hours, no installation.|Solo zonas y software autorizados localmente. Informes cada 6 horas, sin instalación.|Zones et logiciels autorisés localement uniquement. Rapports toutes les 6 heures, sans installation.|Yalnızca onaylı bölgeler ve yerel onaylı yazılım. Her 6 saatte rapor, kurulum yok.|Только разрешённые зоны и локально разрешённое ПО. Отчёт каждые 6 часов, без установки.|Samo odobrene zone i lokalno odobren softver. Izveštaj na 6 sati, bez instalacije.
Inventur konfigurieren|Configure inventory|Configurar inventario|Configurer l’inventaire|Envanteri yapılandır|Настроить инвентаризацию|Podesi inventar
Meldeschwelle|Notification threshold|Umbral de notificación|Seuil de notification|Bildirim eşiği|Порог уведомлений|Prag obaveštavanja
Alle Hinweise|All indicators|Todos los avisos|Tous les signaux|Tüm uyarılar|Все сигналы|Sva upozorenja
KEV oder kritische Vorfälle|KEV or critical incidents|KEV o incidentes críticos|KEV ou incidents critiques|KEV veya kritik olaylar|KEV или критические инциденты|KEV ili kritični incidenti
Nur kritische Vorfälle|Critical incidents only|Solo incidentes críticos|Incidents critiques uniquement|Yalnızca kritik olaylar|Только критические инциденты|Samo kritični incidenti`);
 add(`Bewertung|Review|Evaluación|Évaluation|Değerlendirme|Оценка|Procena
Nicht bewertet|Unreviewed|Sin evaluar|Non évalué|Değerlendirilmedi|Не оценено|Nije procenjeno
Bewertung überholt|Review outdated|Evaluación desactualizada|Évaluation obsolète|Değerlendirme güncel değil|Оценка устарела|Procena zastarela
Handlungsbedarf|Action needed|Requiere atención|Action requise|İşlem gerekli|Требуется действие|Potrebna reakcija
Unbedenklich|Benign|Benigno|Bénin|Zararsız|Безвредно|Bezopasno
Unklar|Inconclusive|No concluyente|Non concluant|Belirsiz|Неясно|Nejasno
Fallbewertung|Case review|Evaluación del caso|Évaluation du dossier|Olay değerlendirmesi|Оценка инцидента|Procena slučaja
Fallbewertungen|Case reviews|Evaluaciones de casos|Évaluations des dossiers|Olay değerlendirmeleri|Оценки инцидентов|Procene slučajeva
Letzte Bewertung|Last review|Última evaluación|Dernière évaluation|Son değerlendirme|Последняя оценка|Poslednja procena
Bewertungen dokumentieren die Prüfung und ändern keine Erkennungsregeln.|Reviews document the assessment and do not change detection rules.|Las evaluaciones documentan la revisión y no cambian las reglas de detección.|Les évaluations documentent la vérification sans modifier les règles de détection.|Değerlendirmeler incelemeyi belgeler, algılama kurallarını değiştirmez.|Оценки документируют проверку и не изменяют правила обнаружения.|Procene dokumentuju proveru i ne menjaju pravila detekcije.
Neue Befunde seit der letzten Bewertung. Bitte erneut prüfen.|New findings since the last review. Please reassess.|Nuevos hallazgos desde la última evaluación. Revise de nuevo.|Nouveaux constats depuis la dernière évaluation. Veuillez réexaminer.|Son değerlendirmeden beri yeni bulgular var. Yeniden inceleyin.|После последней оценки появились новые данные. Повторите проверку.|Novi nalazi od poslednje procene. Ponovo proverite.
Regelkatalog|Rule catalog|Catálogo de reglas|Catalogue des règles|Kural kataloğu|Каталог правил|Katalog pravila
Regel suchen|Search rules|Buscar reglas|Rechercher des règles|Kural ara|Поиск правил|Pretraži pravila
Regel|Rule|Regla|Règle|Kural|Правило|Pravilo
Alle Quellen|All sources|Todas las fuentes|Toutes les sources|Tüm kaynaklar|Все источники|Svi izvori
Zahlen beziehen sich auf gespeicherte Treffer und aktuelle Fallbewertungen im ausgewählten Zonenbereich, nicht auf Erkennungsgenauigkeit.|Counts refer to retained findings and current case reviews in the selected zones, not detection accuracy.|Los recuentos se refieren a hallazgos guardados y evaluaciones actuales de las zonas seleccionadas, no a la precisión de detección.|Les chiffres concernent les constats conservés et les évaluations actuelles des zones sélectionnées, pas la précision de la détection.|Sayılar seçili bölgelerdeki saklanan bulguları ve güncel olay değerlendirmelerini gösterir, algılama doğruluğunu değil.|Числа относятся к сохранённым данным и текущим оценкам в выбранных зонах, а не к точности обнаружения.|Brojevi se odnose na sačuvane nalaze i aktuelne procene u izabranim zonama, ne na tačnost detekcije.
Erklärbare Vorfallanalyse|Explainable incident analysis|Análisis explicable del incidente|Analyse explicable des incidents|Açıklanabilir olay analizi|Объяснимый анализ инцидента|Objašnjiva analiza incidenta
Nachvollziehbare Auswertung der gespeicherten Befunde; kein generatives KI-Modell.|Traceable evaluation of retained evidence; not a generative AI model.|Evaluación trazable de los hallazgos guardados; no es un modelo de IA generativa.|Analyse traçable des constats conservés ; pas un modèle d’IA générative.|Saklanan bulguların izlenebilir değerlendirmesi; üretken yapay zekâ modeli değildir.|Прозрачная оценка сохранённых данных; не генеративная модель ИИ.|Proverljiva analiza sačuvanih nalaza; nije generativni AI model.
Unterschiedliche Ereignisse|Distinct events|Eventos distintos|Événements distincts|Farklı olaylar|Различные события|Različiti događaji
Blockiert bedeutet nicht, dass ein Transfer stattgefunden hat.|A blocked action does not mean a transfer occurred.|Una acción bloqueada no implica que se produjera una transferencia.|Une action bloquée ne signifie pas qu’un transfert a eu lieu.|Engellenen işlem aktarımın gerçekleştiği anlamına gelmez.|Блокировка не означает, что передача состоялась.|Blokirana radnja ne znači da je prenos izvršen.
Zeitlich nahe Befunde|Related in time|Hallazgos cercanos en el tiempo|Constats proches dans le temps|Zamansal olarak yakın bulgular|Близкие по времени события|Vremenski bliski nalazi
Gleiches Gerät und gleiche Zone, höchstens 10 Minuten Abstand. Keine bewiesene Kausalität.|Same device and zone, at most 10 minutes apart. No proven causation.|Mismo dispositivo y zona, con hasta 10 minutos de diferencia. No demuestra causalidad.|Même appareil et même zone, à 10 minutes maximum d’intervalle. Pas de causalité prouvée.|Aynı cihaz ve bölge, en fazla 10 dakika fark. Kanıtlanmış nedensellik yok.|Одно устройство и зона, интервал не более 10 минут. Причинность не доказана.|Isti uređaj i zona, najviše 10 minuta razmaka. Uzročnost nije dokazana.
Keine passenden zeitlichen Beziehungen in den gespeicherten Befunden.|No matching temporal relationships in the retained findings.|No hay relaciones temporales coincidentes en los hallazgos guardados.|Aucune relation temporelle correspondante dans les constats conservés.|Saklanan bulgularda eşleşen zamansal ilişki yok.|В сохранённых данных нет подходящих временных связей.|Nema odgovarajućih vremenskih veza u sačuvanim nalazima.
Ereignispaare|Event pairs|Pares de eventos|Paires d’événements|Olay çiftleri|Пары событий|Parovi događaja
Belege auswählen|Select evidence|Seleccionar evidencias|Sélectionner les preuves|Kanıtı seç|Выбрать данные|Izaberi dokaze
KI-Richtlinienhinweis & Endpunktbefund|AI policy alert & endpoint finding|Alerta de política de IA y hallazgo del endpoint|Alerte de politique IA et constat terminal|Yapay zekâ politika uyarısı ve uç nokta bulgusu|Сигнал политики ИИ и данные конечной точки|AI upozorenje o pravilima i nalaz uređaja
Gemeldeter erlaubter KI-Transfer & Netzwerkhinweis|Reported allowed AI transfer & network alert|Transferencia de IA permitida notificada y alerta de red|Transfert IA autorisé signalé et alerte réseau|Bildirilen izinli yapay zekâ aktarımı ve ağ uyarısı|Сообщённая разрешённая передача ИИ и сетевой сигнал|Prijavljeni dozvoljeni AI prenos i mrežno upozorenje
KI-Datenschutzhinweis & Netzwerkhinweis|AI data protection alert & network alert|Alerta de protección de datos de IA y de red|Alerte de protection des données IA et réseau|Yapay zekâ veri koruma ve ağ uyarısı|Сигнал защиты данных ИИ и сетевой сигнал|AI upozorenje zaštite podataka i mrežno upozorenje
Prozessaktivität & Netzwerkaktivität|Process & network activity|Actividad de procesos y de red|Activité des processus et du réseau|Süreç ve ağ etkinliği|Активность процессов и сети|Aktivnost procesa i mreže
Anmeldefehler & Cloud-Richtlinienverstoß|Login failures & cloud policy alert|Fallos de inicio de sesión y alerta de política de nube|Échecs de connexion et alerte de politique cloud|Oturum açma hataları ve bulut politika uyarısı|Ошибки входа и сигнал облачной политики|Greške prijave i upozorenje o cloud pravilima
Dateiänderungen & Endpunktbefund|File changes & endpoint finding|Cambios de archivos y hallazgo del endpoint|Modifications de fichiers et constat terminal|Dosya değişiklikleri ve uç nokta bulgusu|Изменения файлов и данные конечной точки|Promene datoteka i nalaz uređaja
Agent-Prüfstatus|Agent check status|Estado de verificación del agente|État de vérification de l’agent|Ajan kontrol durumu|Статус проверки агента|Status provere agenta
Aus den zuletzt empfangenen Diagnosen; kein unabhängiger Sicherheitsnachweis.|Based on the latest received diagnostics; not independent security assurance.|Basado en los últimos diagnósticos recibidos; no es una garantía de seguridad independiente.|Basé sur les derniers diagnostics reçus ; pas une preuve de sécurité indépendante.|Son alınan tanı verilerine dayanır; bağımsız güvenlik kanıtı değildir.|На основе последних диагностических данных; не независимое подтверждение безопасности.|Na osnovu poslednjih primljenih dijagnostičkih podataka; nije nezavisna potvrda bezbednosti.
Basisdaten gemeldet|Baseline data reported|Datos básicos informados|Données de base reçues|Temel veriler bildirildi|Базовые данные получены|Osnovni podaci prijavljeni
Prüfung empfohlen|Review recommended|Revisión recomendada|Vérification recommandée|İnceleme önerilir|Рекомендуется проверка|Preporučena provera
Messdaten fehlen|Measurements missing|Faltan mediciones|Mesures manquantes|Ölçümler eksik|Измерения отсутствуют|Nedostaju merenja
Kompatibilitätstest|Compatibility test|Prueba de compatibilidad|Test de compatibilité|Uyumluluk testi|Тест совместимости|Test kompatibilnosti
Aktuelle Messung|Current measurement|Medición actual|Mesure actuelle|Güncel ölçüm|Текущее измерение|Aktuelno merenje
PQ-Verbindung|PQ connection|Conexión PQ|Connexion PQ|PQ bağlantısı|Соединение PQ|PQ veza
Integritätsmeldung|Integrity report|Informe de integridad|Rapport d’intégrité|Bütünlük bildirimi|Отчёт о целостности|Izveštaj o integritetu
Auslastung & Prozesse|Resources & processes|Recursos y procesos|Ressources et processus|Kaynaklar ve süreçler|Ресурсы и процессы|Resursi i procesi
Lokaler Scanner|Local scanner|Escáner local|Scanner local|Yerel tarayıcı|Локальный сканер|Lokalni skener
Nicht gemeldet|Not reported|No informado|Non signalé|Bildirilmedi|Не сообщено|Nije prijavljeno
Prüfen|Check|Revisar|Vérifier|Kontrol et|Проверить|Proveri`);

 add(`Vorfall-Triage|Case triage|Triaje de casos|Tri des incidents|Vaka triyajı|Сортировка инцидентов|Trijaža slučajeva
Gespeicherte Fälle in der ausgewählten Zone; Labortests sind separat gezählt.|Retained cases in the selected zone; lab tests are counted separately.|Casos guardados en la zona seleccionada; las pruebas de laboratorio se cuentan por separado.|Incidents conservés dans la zone sélectionnée ; les tests de laboratoire sont comptés séparément.|Seçili bölgedeki saklanan vakalar; laboratuvar testleri ayrı sayılır.|Сохранённые случаи в выбранной зоне; лабораторные тесты считаются отдельно.|Sačuvani slučajevi u izabranoj zoni; laboratorijski testovi se broje odvojeno.
Hohe Priorität|High priority|Prioridad alta|Priorité élevée|Yüksek öncelik|Высокий приоритет|Visok prioritet
Prüfung ausstehend|Review pending|Revisión pendiente|Examen en attente|İnceleme bekliyor|Ожидает проверки|Čeka proveru
Fall suchen|Search cases|Buscar casos|Rechercher des incidents|Vaka ara|Поиск случаев|Pretraži slučajeve
Gerät oder Fall-ID|Device or case ID|Dispositivo o ID de caso|Appareil ou ID d’incident|Cihaz veya vaka kimliği|Устройство или ID случая|Uređaj ili ID slučaja
Alle Bewertungen|All reviews|Todas las revisiones|Toutes les évaluations|Tüm incelemeler|Все оценки|Sve procene
Aktuell bewertet|Current review|Revisión actual|Évaluation à jour|Güncel inceleme|Актуальная оценка|Aktuelna procena
Sortierung|Sort order|Orden|Ordre de tri|Sıralama|Сортировка|Redosled
Neueste zuerst|Newest first|Más recientes primero|Les plus récents d’abord|En yeni önce|Сначала новые|Najnovije prvo
Höchstes Risiko zuerst|Highest risk first|Mayor riesgo primero|Risque le plus élevé d’abord|En yüksek risk önce|Сначала наибольший риск|Najviši rizik prvo
Älteste zuerst|Oldest first|Más antiguos primero|Les plus anciens d’abord|En eski önce|Сначала старые|Najstarije prvo
Passende Fälle|Matching cases|Casos coincidentes|Incidents correspondants|Eşleşen vakalar|Подходящие случаи|Odgovarajući slučajevi
Suchen|Search|Buscar|Rechercher|Ara|Поиск|Pretraži
Zurücksetzen|Reset|Restablecer|Réinitialiser|Sıfırla|Сбросить|Poništi
Seite|Page|Página|Page|Sayfa|Страница|Stranica`);
 function setRegion(r){if(r&&languages.some(x=>x[0]===r.language)&&countries.includes(r.country)){region={...defaults,...r};apply()}}
 function setPersonal(v){personal=languages.some(x=>x[0]===v)?v:'';try{localStorage.setItem('vigilyn-language',personal)}catch{}apply()}
 function options(value,includeDefault=false){return (includeDefault?'<option value="" '+(!value?'selected':'')+'>'+h('Systemsprache verwenden')+'</option>':'')+languages.map(([id,f,label])=>'<option value="'+id+'" '+(value===id?'selected':'')+'>'+f+' '+escape(label)+'</option>').join('')}
 function selectHTML(){return '<label class="locale-selector"><span class="locale-flag" aria-hidden="true">'+languages.find(x=>x[0]===lang())[1]+'</span><select id="displayLanguage" aria-label="'+h('Sprache')+'">'+options(personal,true)+'</select></label>'}
 if(typeof MutationObserver!=='undefined'&&document.body){const observer=new MutationObserver(()=>apply());observer.observe(document.body,{childList:true,subtree:true})}
 return {t,h,escape,apply,setRegion,setPersonal,lang,locale,region:()=>({...region}),personal:()=>personal,languages,countries,flag,countryName,options,selectHTML,dateTime,dateOnly,timeOnly,number,glossary}
})();
