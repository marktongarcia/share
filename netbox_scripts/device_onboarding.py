"""NetBox device onboarding with serial-keyed ZTP/POAP configuration output.

Workflow
========
1. Validate a structured hostname: ``DEVICE-SITE-LOCATION-TENANT``.
2. Derive the Device Role from the hostname's first character.
3. Resolve Site, Location, and Tenant records from the hostname codes.
4. Create a planned Device from the selected Device Type. NetBox then
   instantiates the Device Type's interface templates on the new Device.
5. Assign the requested management IP to the selected interface template's
   instantiated interface and make it the Device's primary address.
6. Select a NetBox Config Template from the Device Type's default Platform.
7. Render a bootstrap configuration and, on committed runs, publish it as
   ``<serial>.cfg`` under ``ZTP_CONFIG_ROOT`` for the shared Nginx file server.

The script is create-only: existing hostnames, serial numbers, and global-table
management addresses abort the run. NetBox Branching supplies the active branch
context to the background job, so all database lookups and writes occur in the
branch from which the script was launched. The output filesystem is shared and
is not branch-scoped.

Required NetBox data
====================
- Device Roles referenced by ``ROLE_SLUG_BY_CODE``.
- Sites whose name, slug, or facility ID matches the hostname site code.
- Locations whose name or slug matches within the resolved Site.
- Tenants whose name or slug matches the hostname tenant code.
- Device Types with a default Platform and Interface Templates.
- Config Templates named ``bootstrap_iosxe`` and ``bootstrap_nxos``.

Deployment requirement
======================
Both the NetBox web and worker containers must mount the shared file-server
directory at ``/srv/ztp``. ``ZTP_CONFIG_ROOT`` defaults to
``/srv/ztp/bootstrap``. Dry runs render a preview but never publish a file.
"""

import os
import re
import tempfile
from pathlib import Path

from django.core.exceptions import ValidationError
from django.db.models import Q

from dcim.choices import DeviceStatusChoices
from dcim.models import (
    Device,
    DeviceRole,
    DeviceType,
    InterfaceTemplate,
    Location,
    Manufacturer,
    Site,
)
from extras.models import ConfigTemplate
from extras.scripts import (
    IPAddressVar,
    IPAddressWithMaskVar,
    ObjectVar,
    Script,
    StringVar,
)
from ipam.models import IPAddress
from tenancy.models import Tenant
from utilities.exceptions import AbortScript


class DeviceOnboarding(Script):
    """Create a modeled device and publish its platform bootstrap configuration."""

    # Hostname prefix -> exact NetBox Device Role slug. Multiple hardware or
    # function codes may intentionally resolve to the same generic role.
    ROLE_SLUG_BY_CODE = {
        "X": "switch",
        "D": "switch",
        "H": "switch",
        "P": "switch",
        "M": "switch",
        "A": "switch",
        "R": "router",
        "F": "firewall",
    }

    # Default Platform slug -> (NetBox Config Template name, platform family).
    # Add aliases here when production uses a different Platform slug. The
    # family value is retained for logging/future routing; files share one root.
    TEMPLATE_BY_PLATFORM = {
        "ios": ("bootstrap_iosxe", "iosxe"),
        "ios-xe": ("bootstrap_iosxe", "iosxe"),
        "iosxe": ("bootstrap_iosxe", "iosxe"),
        "nx-os": ("bootstrap_nxos", "nxos"),
        "nxos": ("bootstrap_nxos", "nxos"),
    }

    # This path must be a shared bind mount in the RQ worker. Otherwise a file
    # is written only into the worker container's ephemeral filesystem.
    OUTPUT_ROOT = Path(os.environ.get("ZTP_CONFIG_ROOT", "/srv/ztp/bootstrap"))

    class Meta:
        name = "Device Onboarding"
        description = (
            "Create a device, instantiate its Device Type components, assign its "
            "management address, and return bootstrap input data"
        )
        fieldsets = (
            (
                "Device",
                (
                    "hostname",
                    "serial_number",
                    "manufacturer",
                    "device_type",
                ),
            ),
            (
                "Management Network",
                ("management_interface", "management_ip", "gateway"),
            ),
        )
        scheduling_enabled = False
        # Make an explicit committed run necessary while this is being tested.
        commit_default = False

    hostname = StringVar(
        label="Hostname",
        max_length=64,
        description=(
            "Example: XPCA-SITE-LOC01-TEN1. Format: "
            "ROLE+ID-SITE-LOCATION-TENANT"
        ),
    )
    serial_number = StringVar(
        label="Serial number",
        max_length=64,
        description="A new, unique device serial number",
    )
    manufacturer = ObjectVar(label="Manufacturer", model=Manufacturer, selector=True)
    device_type = ObjectVar(
        label="Device model",
        model=DeviceType,
        selector=True,
        query_params={"manufacturer_id": "$manufacturer"},
    )
    management_interface = ObjectVar(
        label="Management interface",
        model=InterfaceTemplate,
        selector=True,
        query_params={"device_type_id": "$device_type"},
        description=(
            "Interface template from the selected Device Type that will receive "
            "the management address"
        ),
    )
    management_ip = IPAddressWithMaskVar(
        label="Management IP",
        description="Example: 192.0.2.12/24",
    )
    gateway = IPAddressVar(
        label="Default gateway",
        description="Example: 192.0.2.1",
    )

    @classmethod
    def _validate_hostname(cls, hostname):
        """Validate and split the production hostname convention.

        Expected form is ``DEVICE-SITE-LOCATION-TENANT``. The first character
        of DEVICE is the role code. All segments are uppercase alphanumeric.

        Returns:
            Tuple of role, site, location, and tenant codes.

        Raises:
            AbortScript: If the structure, length, characters, or role code is
                invalid.
        """
        parts = hostname.split("-")
        if len(parts) != 4:
            raise AbortScript(
                "Hostname must contain exactly four hyphen-delimited parts: "
                "ROLE+ID-SITE-LOCATION-TENANT (example: XPCA-SITE-LOC01-TEN1)."
            )

        device_id, site_code, location_code, tenant_code = parts
        segment_rules = (
            ("device identifier", device_id, 2, 16),
            ("site", site_code, 4, 4),
            ("location", location_code, 2, 5),
            ("tenant", tenant_code, 2, 4),
        )
        errors = []
        for label, value, minimum, maximum in segment_rules:
            if not re.fullmatch(r"[A-Z0-9]+", value):
                errors.append(f"{label} segment {value!r} must use uppercase letters/numbers only")
            if not minimum <= len(value) <= maximum:
                expected = str(minimum) if minimum == maximum else f"{minimum}-{maximum}"
                errors.append(f"{label} segment {value!r} must be {expected} characters")

        role_code = device_id[0] if device_id else ""
        if role_code not in cls.ROLE_SLUG_BY_CODE:
            supported = ", ".join(
                f"{code}={slug}" for code, slug in cls.ROLE_SLUG_BY_CODE.items()
            )
            errors.append(f"unsupported role code {role_code!r}; supported: {supported}")

        if errors:
            raise AbortScript("Invalid hostname: " + "; ".join(errors))

        return role_code, site_code, location_code, tenant_code

    @staticmethod
    def _resolve_site(site_code):
        """Return the one Site matching a code by name, slug, or facility ID."""
        matches = Site.objects.filter(
            Q(name__iexact=site_code)
            | Q(slug__iexact=site_code)
            | Q(facility__iexact=site_code)
        ).distinct()
        count = matches.count()
        if count == 0:
            raise AbortScript(
                f"Hostname site code {site_code!r} does not match any Site name, "
                "slug, or facility ID."
            )
        if count > 1:
            raise AbortScript(
                f"Hostname site code {site_code!r} matches multiple Sites."
            )
        return matches.get()

    @classmethod
    def _resolve_role(cls, role_code):
        """Resolve a hostname role code to its exact configured role slug."""
        role_slug = cls.ROLE_SLUG_BY_CODE[role_code]
        try:
            return DeviceRole.objects.get(slug__iexact=role_slug)
        except DeviceRole.DoesNotExist as error:
            raise AbortScript(
                f"Role code {role_code!r} requires Device Role slug {role_slug!r}, "
                "but it does not exist."
            ) from error

    @staticmethod
    def _resolve_location(site, location_code):
        """Return the unique Location matching the code within the Site."""
        matches = Location.objects.filter(site=site).filter(
            Q(name__iexact=location_code) | Q(slug__iexact=location_code)
        ).distinct()
        count = matches.count()
        if count == 0:
            raise AbortScript(
                f"Hostname location code {location_code!r} does not match a Location "
                f"name or slug at Site {site.name!r}."
            )
        if count > 1:
            raise AbortScript(
                f"Hostname location code {location_code!r} matches multiple Locations "
                f"at Site {site.name!r}."
            )
        return matches.get()

    @staticmethod
    def _resolve_tenant(tenant_code):
        """Return the unique Tenant matching the code by name or slug."""
        matches = Tenant.objects.filter(
            Q(name__iexact=tenant_code) | Q(slug__iexact=tenant_code)
        ).distinct()
        count = matches.count()
        if count == 0:
            raise AbortScript(
                f"Hostname tenant code {tenant_code!r} does not match any Tenant name or slug."
            )
        if count > 1:
            raise AbortScript(
                f"Hostname tenant code {tenant_code!r} matches multiple Tenants."
            )
        return matches.get()

    @staticmethod
    def _abort_on_conflicts(hostname, serial_number, management_ip):
        """Abort a create-only run when any unique onboarding key is in use.

        IP uniqueness is checked in the global routing table (VRF is null).
        Extend this method if onboarding later accepts a VRF as form input.
        """
        conflicts = []

        if Device.objects.filter(name__iexact=hostname).exists():
            conflicts.append(f"hostname {hostname!r} already exists")

        if Device.objects.filter(serial__iexact=serial_number).exists():
            conflicts.append(f"serial number {serial_number!r} already exists")

        # This form currently assigns addresses in the global routing table.
        if IPAddress.objects.filter(
            address__net_host=str(management_ip.ip),
            vrf__isnull=True,
        ).exists():
            conflicts.append(
                f"management address {management_ip.ip} already exists in the global table"
            )

        if conflicts:
            raise AbortScript("Cannot onboard device: " + "; ".join(conflicts))

    @classmethod
    def _render_bootstrap(cls, device, management_interface, management_ip, gateway):
        """Render the branch-local Config Template selected by Device Platform.

        The template receives the saved Device and instantiated management
        Interface plus the original form values. Templates can iterate
        ``device.interfaces`` to generate model-specific port configuration.

        Returns:
            A tuple containing normalized rendered text and platform family.
        """
        if device.platform is None:
            raise AbortScript(
                f"Device Type {device.device_type} has no default Platform. "
                "Assign IOS-XE or NX-OS before generating bootstrap configuration."
            )

        platform_slug = device.platform.slug.lower()
        try:
            template_name, output_family = cls.TEMPLATE_BY_PLATFORM[platform_slug]
        except KeyError as error:
            supported = ", ".join(sorted(cls.TEMPLATE_BY_PLATFORM))
            raise AbortScript(
                f"Platform {device.platform.name!r} ({platform_slug}) is not supported. "
                f"Supported platform slugs: {supported}."
            ) from error

        try:
            template = ConfigTemplate.objects.get(name=template_name)
        except ConfigTemplate.DoesNotExist as error:
            raise AbortScript(
                f"NetBox Config Template {template_name!r} does not exist in the active branch."
            ) from error
        except ConfigTemplate.MultipleObjectsReturned as error:
            raise AbortScript(
                f"Multiple NetBox Config Templates are named {template_name!r}."
            ) from error

        rendered = template.render(
            context={
                "device": device,
                "management_interface": management_interface,
                "management_ip": management_ip,
                "gateway": gateway,
            }
        )
        return rendered.rstrip() + "\n", output_family

    @classmethod
    def _write_bootstrap(cls, serial_number, rendered_config):
        """Atomically publish ``<serial>.cfg`` to the shared ZTP directory.

        A temporary file is flushed and fsynced before ``Path.replace()``. ZTP
        clients therefore see either the previous complete file or the new
        complete file, never a partially written configuration.
        """
        output_directory = cls.OUTPUT_ROOT
        output_directory.mkdir(mode=0o2770, parents=True, exist_ok=True)
        output_path = output_directory / f"{serial_number}.cfg"

        temporary_path = None
        try:
            with tempfile.NamedTemporaryFile(
                mode="w",
                encoding="utf-8",
                dir=output_directory,
                prefix=f".{serial_number}.",
                suffix=".tmp",
                delete=False,
            ) as temporary_file:
                temporary_file.write(rendered_config)
                temporary_file.flush()
                os.fsync(temporary_file.fileno())
                temporary_path = Path(temporary_file.name)
            temporary_path.chmod(0o640)
            temporary_path.replace(output_path)
        finally:
            if temporary_path and temporary_path.exists():
                temporary_path.unlink()

        return output_path

    def run(self, data, commit):
        """Validate inputs, create NetBox objects, render, and optionally publish.

        NetBox wraps Script execution in a transaction. With commit disabled,
        the Device/IP changes are rolled back and this method deliberately skips
        the external filesystem write. With commit enabled, the serial-keyed
        configuration is published near the end of the successful run.
        """
        # Normalize the hostname to the uppercase production convention. Keep
        # serial case as entered because the ZTP process uses it as its lookup key.
        hostname = data["hostname"].strip().upper()
        serial_number = data["serial_number"].strip()
        device_type = data["device_type"]
        management_ip = data["management_ip"]
        gateway = data["gateway"]
        management_template = data["management_interface"]

        if not re.fullmatch(r"[A-Za-z0-9._-]+", serial_number):
            raise AbortScript(
                "Serial number may contain only letters, numbers, dots, underscores, "
                "and hyphens because it is used as the bootstrap filename."
            )

        # Hostname metadata is authoritative: there are no separate Site, Role,
        # Location, or Tenant selectors that could disagree with the name.
        role_code, site_code, location_code, tenant_code = self._validate_hostname(hostname)
        site = self._resolve_site(site_code)
        device_role = self._resolve_role(role_code)
        location = self._resolve_location(site, location_code)
        tenant = self._resolve_tenant(tenant_code)

        if device_type.manufacturer_id != data["manufacturer"].pk:
            raise AbortScript("The selected device model does not belong to the manufacturer.")

        if management_template.device_type_id != device_type.pk:
            raise AbortScript(
                "The selected management interface does not belong to the selected Device Type."
            )

        if gateway.version != management_ip.version:
            raise AbortScript("The management IP and gateway use different IP versions.")

        if gateway not in management_ip:
            raise AbortScript(
                f"Gateway {gateway} is outside management subnet {management_ip.cidr}."
            )

        # Fail before writing anything so operators get all uniqueness conflicts
        # in one message and existing inventory is never changed implicitly.
        self._abort_on_conflicts(hostname, serial_number, management_ip)

        device = Device(
            name=hostname,
            serial=serial_number,
            site=site,
            location=location,
            tenant=tenant,
            role=device_role,
            device_type=device_type,
            status=DeviceStatusChoices.STATUS_PLANNED,
        )

        try:
            device.full_clean()
            # On initial Device.save(), NetBox instantiates every component
            # template defined by the selected Device Type, including interfaces.
            device.save()

            # Match the newly instantiated Interface back to the InterfaceTemplate
            # selected in the dependent form dropdown.
            management_interface = device.interfaces.get(name=management_template.name)
            ip_address = IPAddress(
                address=str(management_ip),
                status="active",
                description=f"Management address for {device.name}",
            )
            ip_address.assigned_object = management_interface
            ip_address.full_clean()
            ip_address.save()

            if management_ip.version == 4:
                device.primary_ip4 = ip_address
            else:
                device.primary_ip6 = ip_address
            device.full_clean()
            device.save()
        except ValidationError as error:
            raise AbortScript(f"NetBox validation failed: {error}") from error

        self.log_success(
            f"Created {device.name} with {device.interfaces.count()} interfaces",
            obj=device,
        )
        self.log_info(
            f"Assigned {ip_address.address} to {management_interface.name}; "
            f"default gateway {gateway}"
        )
        self.log_info(
            f"Hostname codes: role={role_code} ({device_role.name}), "
            f"site={site_code} ({site.name}), location={location_code} "
            f"({location.name}), tenant={tenant_code} ({tenant.name})"
        )

        # Rendering happens for dry runs too, allowing template validation and a
        # full preview without retaining either database objects or a config file.
        rendered_config, _output_family = self._render_bootstrap(
            device,
            management_interface,
            management_ip,
            gateway,
        )
        if commit:
            # The filesystem is outside the database transaction, so publish only
            # after all model validation and rendering have succeeded.
            try:
                output_path = self._write_bootstrap(
                    device.serial,
                    rendered_config,
                )
            except OSError as error:
                raise AbortScript(
                    f"Unable to write bootstrap configuration under {self.OUTPUT_ROOT}: {error}"
                ) from error
            self.log_success(f"Bootstrap configuration written to {output_path}")
            heading = f"Generated file: {output_path}"
        else:
            self.log_info("Dry run: bootstrap configuration rendered but not written")
            heading = "Dry-run preview; no bootstrap file was written"

        return f"{heading}\n\n{rendered_config}"