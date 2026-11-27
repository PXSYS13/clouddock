package all

import (
	"github.com/PXSYS13/clouddock/internal/domain"
	"github.com/PXSYS13/clouddock/internal/provider"
	"github.com/PXSYS13/clouddock/internal/provider/azureblob"
	"github.com/PXSYS13/clouddock/internal/provider/b2"
	"github.com/PXSYS13/clouddock/internal/provider/box"
	"github.com/PXSYS13/clouddock/internal/provider/dropbox"
	"github.com/PXSYS13/clouddock/internal/provider/ftp"
	"github.com/PXSYS13/clouddock/internal/provider/gcs"
	"github.com/PXSYS13/clouddock/internal/provider/gdrive"
	"github.com/PXSYS13/clouddock/internal/provider/hidrive"
	"github.com/PXSYS13/clouddock/internal/provider/httpmirror"
	"github.com/PXSYS13/clouddock/internal/provider/koofr"
	"github.com/PXSYS13/clouddock/internal/provider/local"
	"github.com/PXSYS13/clouddock/internal/provider/mega"
	"github.com/PXSYS13/clouddock/internal/provider/onedrive"
	"github.com/PXSYS13/clouddock/internal/provider/opendrive"
	"github.com/PXSYS13/clouddock/internal/provider/pcloud"
	"github.com/PXSYS13/clouddock/internal/provider/s3"
	"github.com/PXSYS13/clouddock/internal/provider/seafile"
	"github.com/PXSYS13/clouddock/internal/provider/sftp"
	"github.com/PXSYS13/clouddock/internal/provider/smb"
	"github.com/PXSYS13/clouddock/internal/provider/swift"
	"github.com/PXSYS13/clouddock/internal/provider/webdav"
	"github.com/PXSYS13/clouddock/internal/provider/yadisk"
)

// RegisterAll binds all 23 built-in direct storage providers to the given registry.
// Note: domain.ProviderCrypt, domain.ProviderCompress, and domain.ProviderUnion are virtual
// meta-wrappers resolved dynamically and recursively over any base/upstream endpoints in app.
func RegisterAll(reg *provider.Registry) {
	reg.Register(domain.ProviderLocal, local.New)
	reg.Register(domain.ProviderWebDAV, webdav.New)
	reg.Register(domain.ProviderFTP, ftp.New)
	reg.Register(domain.ProviderFTPS, ftp.New)
	reg.Register(domain.ProviderSFTP, sftp.New)
	reg.Register(domain.ProviderSMB, smb.New)
	reg.Register(domain.ProviderS3, s3.New)
	reg.Register(domain.ProviderYaDisk, yadisk.New)
	reg.Register(domain.ProviderGDrive, gdrive.New)
	reg.Register(domain.ProviderDropbox, dropbox.New)
	reg.Register(domain.ProviderOneDrive, onedrive.New)
	reg.Register(domain.ProviderMega, mega.New)
	reg.Register(domain.ProviderB2, b2.New)
	reg.Register(domain.ProviderPCloud, pcloud.New)
	reg.Register(domain.ProviderBox, box.New)
	reg.Register(domain.ProviderAzureBlob, azureblob.New)
	reg.Register(domain.ProviderGCS, gcs.New)
	reg.Register(domain.ProviderSeafile, seafile.New)
	reg.Register(domain.ProviderKoofr, koofr.New)
	reg.Register(domain.ProviderSwift, swift.New)
	reg.Register(domain.ProviderHiDrive, hidrive.New)
	reg.Register(domain.ProviderOpenDrive, opendrive.New)
	reg.Register(domain.ProviderHTTP, httpmirror.New)
}

// NewRegistry returns a pre-populated Registry with all built-in direct providers.
func NewRegistry() *provider.Registry {
	reg := provider.NewRegistry()
	RegisterAll(reg)
	return reg
}
