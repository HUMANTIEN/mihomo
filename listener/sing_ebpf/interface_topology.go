//go:build with_ebpf && (linux || android)

package sing_ebpf

import (
	"net/netip"
	"slices"

	ECommon "github.com/CHIZI-0618/sing-ebpf"
	"github.com/metacubex/mihomo/listener/sing_tun"
	"github.com/metacubex/sing/common/control"
)

func (i *Inbound) monitoredDefaultInterfaceName() string {
	state := &i.interfaceMonitor
	state.access.Lock()
	defer state.access.Unlock()
	return state.defaultInterfaceName
}

func activeSharedInterfaces(configured []string, defaultInterface string, includeDefaultInterface bool) []string {
	if includeDefaultInterface {
		return slices.Clone(configured)
	}
	return slices.DeleteFunc(slices.Clone(configured), func(interfaceName string) bool {
		return interfaceName == defaultInterface
	})
}

func (i *Inbound) tcAttachmentStateChanged(localInterface string, sharedInterfaces []string) (bool, error) {
	i.tcDataPlaneAccess.RLock()
	defer i.tcDataPlaneAccess.RUnlock()
	if i.tcDataPlane == nil {
		return false, nil
	}
	return i.tcDataPlane.AttachmentStateChanged(localInterface, sharedInterfaces)
}

func (i *Inbound) tcAttachmentDescriptions() []string {
	i.tcDataPlaneAccess.RLock()
	defer i.tcDataPlaneAccess.RUnlock()
	if i.tcDataPlane == nil {
		return nil
	}
	return attachmentDescriptions(i.tcDataPlane.AttachmentDiagnostics(), false)
}

// Keep attachment change logs stable while consuming upstream snapshots.
func attachmentDescriptions(attachments []ECommon.AttachmentInfo, sharedRewrite bool) []string {
	descriptions := make([]string, 0, len(attachments))
	for _, attachment := range attachments {
		description := attachment.InterfaceName + "("
		if !sharedRewrite {
			description += attachment.Role + "," + attachment.Framing + ","
		}
		descriptions = append(descriptions, description+attachment.Mechanism+")")
	}
	slices.Sort(descriptions)
	return descriptions
}

func (i *Inbound) repairTCInfrastructure() (bool, error) {
	i.tcDataPlaneAccess.RLock()
	defer i.tcDataPlaneAccess.RUnlock()
	if i.tcDataPlane == nil {
		return false, nil
	}
	return i.tcDataPlane.RepairInfrastructure()
}

func (i *Inbound) updateTCHostAddresses(hostAddresses []netip.Addr) error {
	i.tcDataPlaneAccess.RLock()
	defer i.tcDataPlaneAccess.RUnlock()
	if i.tcDataPlane == nil {
		return nil
	}
	return i.tcDataPlane.UpdateHostAddresses(hostAddresses)
}

func (i *Inbound) updateCgroupHostAddresses(hostAddresses []netip.Addr) error {
	backend := i.cgroupBackendInstance()
	if backend == nil {
		return nil
	}
	return backend.UpdateHostAddresses(hostAddresses)
}

func (i *Inbound) hostAddresses() []netip.Addr {
	return collectHostAddresses(sing_tun.DefaultInterfaceFinder.Interfaces())
}

func collectHostAddresses(interfaces []control.Interface) []netip.Addr {
	var addresses []netip.Addr
	for _, networkInterface := range interfaces {
		for _, prefix := range networkInterface.Addresses {
			if !prefix.IsValid() {
				continue
			}
			address := prefix.Addr().Unmap()
			if address.IsUnspecified() || address.IsLoopback() {
				continue
			}
			addresses = append(addresses, address)
		}
	}
	slices.SortFunc(addresses, func(left, right netip.Addr) int {
		return left.Compare(right)
	})
	addresses = slices.Compact(addresses)
	return addresses
}
