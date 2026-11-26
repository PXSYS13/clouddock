package all

import (
	"github.com/PXSYS13/clouddock/internal/domain"
	"github.com/PXSYS13/clouddock/internal/provider"
	"github.com/PXSYS13/clouddock/internal/provider/dropbox"
	"github.com/PXSYS13/clouddock/internal/provider/ftp"
	"github.com/PXSYS13/clouddock/internal/provider/gdrive"
	"github.com/PXSYS13/clouddock/internal/provider/local"
	"github.com/PXSYS13/clouddock/internal/provider/s3"
	"github.com/PXSYS13/clouddock/internal/provider/sftp"
	"github.com/PXSYS13/clouddock/internal/provider/webdav"
	"github.com/PXSYS13/clouddock/internal/provider/yadisk"
)

// RegisterAll binds all built-in storage providers to the given registry.
func RegisterAll(reg *provider.Registry) {
	reg.Register(domain.ProviderLocal, local.New)
	reg.Register(domain.ProviderWebDAV, webdav.New)
	reg.Register(domain.ProviderFTP, ftp.New)
	reg.Register(domain.ProviderFTPS, ftp.New)
	reg.Register(domain.ProviderSFTP, sftp.New)
	reg.Register(domain.ProviderS3, s3.New)
	reg.Register(domain.ProviderYaDisk, yadisk.New)
	reg.Register(domain.ProviderGDrive, gdrive.New)
	reg.Register(domain.ProviderDropbox, dropbox.New)
}

// NewRegistry returns a pre-populated Registry with all built-in providers.
func NewRegistry() *provider.Registry {
	reg := provider.NewRegistry()
	RegisterAll(reg)
	return reg
}
