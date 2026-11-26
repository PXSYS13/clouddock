package provider

import "github.com/PXSYS13/clouddock/internal/domain"

// Preset describes a ready-to-use cloud or NAS template surfaced in WebUI and CLI.
type Preset struct {
	ID            string              `json:"id"`
	Name          string              `json:"name"`
	Category      string              `json:"category"` // personal | s3 | enterprise | nas | security
	Kind          domain.ProviderKind `json:"kind"`
	Description   string              `json:"description"`
	DefaultConfig map[string]string   `json:"default_config"`
	RequiredCreds []string            `json:"required_creds"`
	SupportsOAuth bool                `json:"supports_oauth"`
	DocsHint      string              `json:"docs_hint,omitempty"`
}

// BuiltinPresets returns the curated catalog of 26 ready-to-use cloud and NAS presets.
func BuiltinPresets() []Preset {
	return []Preset{
		// --- Личные облака ---
		{
			ID:            "yadisk-rest",
			Name:          "Яндекс.Диск (REST API)",
			Category:      "personal",
			Kind:          domain.ProviderYaDisk,
			Description:   "Официальный REST API v1 с нативным SHA-256 и точными квотами.",
			DefaultConfig: map[string]string{"base_url": "https://cloud-api.yandex.net/v1/disk"},
			RequiredCreds: []string{"access_token"},
			SupportsOAuth: true,
			DocsHint:      "Подключение по OAuth-токену Яндекс ID или через OAuth2-мастер.",
		},
		{
			ID:            "yadisk-webdav",
			Name:          "Яндекс.Диск (WebDAV)",
			Category:      "personal",
			Kind:          domain.ProviderWebDAV,
			Description:   "Быстрое подключение по паролю приложения без настройки OAuth.",
			DefaultConfig: map[string]string{"url": "https://webdav.yandex.ru"},
			RequiredCreds: []string{"password"},
			DocsHint:      "Создайте пароль приложения в Яндекс ID -> Безопасность -> Пароли приложений.",
		},
		{
			ID:            "mailru-webdav",
			Name:          "Облако Mail.ru (WebDAV)",
			Category:      "personal",
			Kind:          domain.ProviderWebDAV,
			Description:   "Прямое подключение к Облаку Mail.ru через WebDAV и пароль для внешнего приложения.",
			DefaultConfig: map[string]string{"url": "https://webdav.cloud.mail.ru"},
			RequiredCreds: []string{"password"},
			DocsHint:      "Создайте пароль для внешнего приложения в настройках безопасности Mail.ru (доступно на тарифах с WebDAV).",
		},
		{
			ID:            "gdrive",
			Name:          "Google Drive",
			Category:      "personal",
			Kind:          domain.ProviderGDrive,
			Description:   "Google Drive REST API v3 с автоматическим обновлением OAuth2-токенов.",
			DefaultConfig: map[string]string{"root_folder_id": "root"},
			RequiredCreds: []string{"access_token", "refresh_token"},
			SupportsOAuth: true,
		},
		{
			ID:            "onedrive",
			Name:          "Microsoft OneDrive",
			Category:      "personal",
			Kind:          domain.ProviderOneDrive,
			Description:   "Microsoft Graph API v1.0, загрузка больших файлов сессиями и QuickXorHash.",
			DefaultConfig: map[string]string{"drive_path": "/me/drive"},
			RequiredCreds: []string{"access_token", "refresh_token"},
			SupportsOAuth: true,
		},
		{
			ID:            "dropbox",
			Name:          "Dropbox",
			Category:      "personal",
			Kind:          domain.ProviderDropbox,
			Description:   "Dropbox API v2 с поддержкой кириллицы, сессий загрузки и 4 MiB content_hash.",
			DefaultConfig: map[string]string{},
			RequiredCreds: []string{"access_token", "refresh_token"},
			SupportsOAuth: true,
		},
		{
			ID:            "mega",
			Name:          "MEGA.nz (20 ГБ бесплатно)",
			Category:      "personal",
			Kind:          domain.ProviderMega,
			Description:   "Сквозное шифрование MEGA, 20 ГБ бесплатного хранилища, поддержка 2FA.",
			DefaultConfig: map[string]string{},
			RequiredCreds: []string{"password"},
			DocsHint:      "Укажите email в config.username и пароль (при 2FA — одноразовый код).",
		},
		{
			ID:            "pcloud-eu",
			Name:          "pCloud (EU / US)",
			Category:      "personal",
			Kind:          domain.ProviderPCloud,
			Description:   "Нативный REST API pCloud с серверным SHA-256 и квотами.",
			DefaultConfig: map[string]string{"region": "eu"},
			RequiredCreds: []string{"access_token"},
			SupportsOAuth: true,
		},
		{
			ID:            "box",
			Name:          "Box",
			Category:      "personal",
			Kind:          domain.ProviderBox,
			Description:   "Box REST API v2.0 с квотами и автоматическим обновлением OAuth2.",
			DefaultConfig: map[string]string{},
			RequiredCreds: []string{"access_token", "refresh_token"},
			SupportsOAuth: true,
		},
		{
			ID:            "koofr",
			Name:          "Koofr",
			Category:      "personal",
			Kind:          domain.ProviderKoofr,
			Description:   "Европейское облако Koofr (REST API v2, поддержка lifetime-аккаунтов).",
			DefaultConfig: map[string]string{"base_url": "https://app.koofr.net"},
			RequiredCreds: []string{"password"},
			DocsHint:      "Укажите email и пароль приложения из настроек Koofr.",
		},

		// --- Личный NAS и Self-Hosted ---
		{
			ID:            "nas-smb",
			Name:          "Личный NAS / Windows / Keenetic (SMB)",
			Category:      "nas",
			Kind:          domain.ProviderSMB,
			Description:   "Прямое подключение по SMB2/SMB3 к Synology, QNAP, TrueNAS, роутеру Keenetic или Windows-шаре.",
			DefaultConfig: map[string]string{"port": "445", "allow_lan": "true"},
			RequiredCreds: []string{"password"},
		},
		{
			ID:            "nas-sftp",
			Name:          "Личный NAS / Linux-сервер (SFTP)",
			Category:      "nas",
			Kind:          domain.ProviderSFTP,
			Description:   "Защищённый SFTP по SSH с обязательной фиксацией SHA-256 отпечатка сервера (TOFU).",
			DefaultConfig: map[string]string{"port": "22", "allow_lan": "true"},
			RequiredCreds: []string{"password"},
		},
		{
			ID:            "nas-ftps",
			Name:          "Личный NAS (FTPS / FTP)",
			Category:      "nas",
			Kind:          domain.ProviderFTPS,
			Description:   "Explicit/Implicit FTPS с TLS 1.2+ по умолчанию и защитой от PASV bounce.",
			DefaultConfig: map[string]string{"port": "21", "tls_mode": "explicit", "allow_lan": "true"},
			RequiredCreds: []string{"password"},
		},
		{
			ID:            "nextcloud-webdav",
			Name:          "Nextcloud / OwnCloud (WebDAV)",
			Category:      "nas",
			Kind:          domain.ProviderWebDAV,
			Description:   "Self-hosted облако по WebDAV (/remote.php/dav/files/<user>).",
			DefaultConfig: map[string]string{"url": "https://cloud.example.com/remote.php/dav/files/USER"},
			RequiredCreds: []string{"password"},
		},
		{
			ID:            "seafile",
			Name:          "Seafile (Self-Hosted NAS)",
			Category:      "nas",
			Kind:          domain.ProviderSeafile,
			Description:   "Нативный Seafile Web API v2.1 для домашних серверов и командных библиотек.",
			DefaultConfig: map[string]string{"base_url": "https://seafile.example.com"},
			RequiredCreds: []string{"access_token"},
		},

		// --- S3-совместимые и объектные облака ---
		{
			ID:            "aws-s3",
			Name:          "Amazon S3 (AWS)",
			Category:      "s3",
			Kind:          domain.ProviderS3,
			Description:   "Amazon Web Services S3 с чистой подписью SigV4 и многопоточной загрузкой.",
			DefaultConfig: map[string]string{"endpoint_url": "https://s3.amazonaws.com", "region": "us-east-1", "path_style": "false"},
			RequiredCreds: []string{"access_key", "secret_key"},
		},
		{
			ID:            "yandex-s3",
			Name:          "Yandex Object Storage (S3)",
			Category:      "s3",
			Kind:          domain.ProviderS3,
			Description:   "Объектное хранилище Яндекс Облака (чистый AWS SigV4 + Multipart).",
			DefaultConfig: map[string]string{"endpoint_url": "https://storage.yandexcloud.net", "region": "ru-central1", "path_style": "true"},
			RequiredCreds: []string{"access_key", "secret_key"},
		},
		{
			ID:            "vkcloud-s3",
			Name:          "VK Cloud Object Storage (S3)",
			Category:      "s3",
			Kind:          domain.ProviderS3,
			Description:   "Горячее/холодное S3-хранилище VK Cloud (Hotbox / Icebox).",
			DefaultConfig: map[string]string{"endpoint_url": "https://hb.ru-msk.vkcloud-storage.ru", "region": "ru-msk", "path_style": "true"},
			RequiredCreds: []string{"access_key", "secret_key"},
		},
		{
			ID:            "selectel-s3",
			Name:          "Selectel S3",
			Category:      "s3",
			Kind:          domain.ProviderS3,
			Description:   "Объектное хранилище Selectel (ru-1).",
			DefaultConfig: map[string]string{"endpoint_url": "https://s3.ru-1.storage.selcloud.ru", "region": "ru-1", "path_style": "true"},
			RequiredCreds: []string{"access_key", "secret_key"},
		},
		{
			ID:            "timeweb-s3",
			Name:          "Timeweb Cloud S3",
			Category:      "s3",
			Kind:          domain.ProviderS3,
			Description:   "S3-хранилище Timeweb Cloud.",
			DefaultConfig: map[string]string{"endpoint_url": "https://s3.twcstorage.ru", "region": "ru-1", "path_style": "true"},
			RequiredCreds: []string{"access_key", "secret_key"},
		},
		{
			ID:            "cloudflare-r2",
			Name:          "Cloudflare R2 (S3, 0 за трафик)",
			Category:      "s3",
			Kind:          domain.ProviderS3,
			Description:   "Cloudflare R2 с бесплатным исходящим трафиком и 10 ГБ free tier.",
			DefaultConfig: map[string]string{"endpoint_url": "https://<account_id>.r2.cloudflarestorage.com", "region": "auto", "path_style": "true"},
			RequiredCreds: []string{"access_key", "secret_key"},
		},
		{
			ID:            "minio-s3",
			Name:          "MinIO / Локальный S3-сервер",
			Category:      "s3",
			Kind:          domain.ProviderS3,
			Description:   "Домашний или офисный S3-сервер MinIO / Ceph / Garage.",
			DefaultConfig: map[string]string{"endpoint_url": "http://192.168.1.10:9000", "region": "us-east-1", "path_style": "true", "allow_lan": "true"},
			RequiredCreds: []string{"access_key", "secret_key"},
		},
		{
			ID:            "backblaze-b2",
			Name:          "Backblaze B2 (Native API)",
			Category:      "enterprise",
			Kind:          domain.ProviderB2,
			Description:   "Нативный Backblaze B2 API v2 с проверкой SHA-1 и дешёвым холодным хранением.",
			DefaultConfig: map[string]string{},
			RequiredCreds: []string{"access_key", "secret_key"},
		},
		{
			ID:            "azure-blob",
			Name:          "Microsoft Azure Blob Storage",
			Category:      "enterprise",
			Kind:          domain.ProviderAzureBlob,
			Description:   "Azure Blob REST API с авторизацией SharedKey (HMAC-SHA256) или SAS-токеном.",
			DefaultConfig: map[string]string{},
			RequiredCreds: []string{"secret_key"},
		},
		{
			ID:            "gcs",
			Name:          "Google Cloud Storage (GCS)",
			Category:      "enterprise",
			Kind:          domain.ProviderGCS,
			Description:   "Google Cloud Storage JSON API v1 (OAuth2 или Service Account JWT RS256).",
			DefaultConfig: map[string]string{},
			RequiredCreds: []string{"access_token"},
		},

		// --- Клиентское шифрование ---
		{
			ID:            "crypt-vault",
			Name:          "E2EE Шифрованный контейнер (Crypt)",
			Category:      "security",
			Kind:          domain.ProviderCrypt,
			Description:   "Нулевое доверие (как rclone crypt): AES-256-GCM 64 KiB чанки + шифрование имён поверх ЛЮБОГО облака или NAS.",
			DefaultConfig: map[string]string{"filename_encryption": "standard"},
			RequiredCreds: []string{"passphrase"},
			DocsHint:      "Укажите ID базового хранилища (config.base_endpoint_id) и надёжную парольную фразу.",
		},
	}
}
