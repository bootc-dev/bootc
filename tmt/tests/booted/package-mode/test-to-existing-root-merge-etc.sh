#!/bin/bash
set -xeuo pipefail

target_image=localhost/bootc-to-existing-root-merge-etc:latest
etc_dir=/etc/bootc-tmt-merge
cleanup_marker=/etc/bootc-destructive-cleanup
fstab_sentinel='# bootc-tmt-merge-etc host fstab sentinel'
workdir_sentinel_name=merge-etc-workdir-persistence-sentinel

case ${TMT_REBOOT_COUNT:-0} in
    0)
        podman --remote=false image exists "$target_image"
        test ! -e /run/ostree-booted
        test -s /etc/passwd
        test -s /etc/group
        test -s /root/.ssh/authorized_keys
        test ! -e /etc/tmpfiles.d/bootc-root-ssh.conf

        image_group=$(mktemp)
        trap 'rm -f -- "$image_group"' EXIT
        podman --remote=false run --rm --entrypoint cat "$target_image" /etc/group > "$image_group"
        if ! awk -F: '$1 == "root" { count++; if ($3 == 0) gid_zero++ } END { exit !(count == 1 && gid_zero == 1) }' /etc/group; then
            echo 'Host /etc/group must contain exactly one root group with GID 0' >&2
            exit 1
        fi
        if grep -Eq '^(bootc-image-only|bootc-host-only):' /etc/group ||
            awk -F: '$3 == 62001 || $3 == 62002 { found = 1 } END { exit !found }' /etc/group; then
            echo 'Host /etc/group already uses a TMT fixture name or GID' >&2
            exit 1
        fi
        printf '%s\n' 'bootc-host-only:x:62002:' >> /etc/group

        mkdir -p "$etc_dir"
        chmod 0700 "$etc_dir"
        printf '%s\n' image-default > "$etc_dir/default.conf"
        printf '%s\n' host-conflict > "$etc_dir/conflict.conf"
        printf '%s\n' admin-only > "$etc_dir/admin-only.conf"

        # Keep the host fstab in place: --merge-etc must preserve it alongside
        # the new deployment's image and host configuration.
        printf '%s\n' "$fstab_sentinel" >> /etc/fstab
        test -e "$cleanup_marker" && {
            echo "Unexpected pre-existing cleanup marker: $cleanup_marker" >&2
            exit 1
        }

        boot_mount=$(findmnt --noheadings --target /boot --output TARGET,UUID)
        read -r boot_mountpoint boot_uuid <<< "$boot_mount"
        if [[ $boot_mountpoint == /boot && ( -z $boot_uuid || $boot_uuid == - ) ]]; then
            echo 'Separate /boot mount has no UUID discoverable with findmnt' >&2
            exit 1
        fi

        # The TMT-provisioned root key is mounted into the installer container
        # at the path consumed by --root-ssh-authorized-keys.
        podman --remote=false run --rm --privileged --pid=host --user=root:root \
            -v /dev:/dev -v /:/target -v /boot:/target/boot \
            -v /var/lib/containers:/var/lib/containers \
            -v /root/.ssh/authorized_keys:/root-ssh-authorized-keys:ro \
            --security-opt label=type:unconfined_t "$target_image" \
            sh -ec 'exec bootc install to-existing-root --experimental --merge-etc --cleanup --acknowledge-destructive --root-ssh-authorized-keys /root-ssh-authorized-keys'
        test -e "$cleanup_marker"

        # Find the just-created deployment by its merged account fixture.
        new_etc=
        for candidate in /ostree/deploy/*/deploy/*/etc; do
            if [[ -d $candidate ]] && grep -Fqx -- 'bootc-image-only:x:62001:' "$candidate/group" 2>/dev/null; then
                new_etc=$candidate
                break
            fi
        done
        test -n "$new_etc"
        test "$(<"$new_etc/bootc-tmt-merge/root-layer.conf")" = root-layer
        test "$(<"$new_etc/bootc-tmt-merge/default.conf")" = image-default
        test "$(<"$new_etc/bootc-tmt-merge/conflict.conf")" = image-conflict
        ! grep -Fqx -- host-conflict "$new_etc/bootc-tmt-merge/conflict.conf"
        test "$(<"$new_etc/bootc-tmt-merge/admin-only.conf")" = admin-only
        test "$(<"$new_etc/bootc-tmt-merge/image-only.conf")" = image-only
        test "$(stat -c '%a' -- "$new_etc/bootc-tmt-merge")" = 700
        grep -Fqx -- "$fstab_sentinel" "$new_etc/fstab"
        test ! -e "$new_etc/.updated"

        grep -Fqx -- 'root:x:0:' "$new_etc/group"
        grep -Fqx -- 'bootc-image-only:x:62001:' "$new_etc/group"
        grep -Fqx -- 'bootc-host-only:x:62002:' "$new_etc/group"
        image_group_digest=$(sha256sum < "$image_group" | cut -d' ' -f1)
        sidecar=$(find "$new_etc" -type f -name '*.bootc_*' -print -quit)
        test -z "$sidecar"
        test ! -e "$new_etc/group.bootc_$image_group_digest"
        test ! -e "$new_etc/passwd.bootc_$image_group_digest"

        stateroot_var=${new_etc%/deploy/*/etc}/var
        report=$(find "$stateroot_var/lib/bootc/install-merge-etc" -maxdepth 1 -type f -name '*.json' -print -quit)
        test -n "$report"
        jq -e --arg image_group_digest "$image_group_digest" '
            .schema_version == 5 and .outcome == "success" and .code == "success" and
            .phase == "complete" and .scope == "stateroot-var" and
            .reconciliation_state == "committed" and
            (.reconciliation_failures | length) == 0 and
            (.conflicts | length) == 0 and
            .plan.counts.added_host_only_paths >= 1 and
            .plan.counts.overwritten_by_image >= 1 and
            .plan.counts.account_file_merges >= 1 and
            .plan.counts.preserved_host_directory_metadata >= 1 and
            .plan.counts.install_generated_entries_superseded == 0 and
            .completed.counts.added_host_only_paths == .plan.counts.added_host_only_paths and
            .completed.counts.overwritten_by_image == 0 and
            .completed.counts.account_file_merges == .plan.counts.account_file_merges and
            .completed.counts.preserved_host_directory_metadata == .plan.counts.preserved_host_directory_metadata and
            .completed.counts.install_generated_entries_superseded == 0 and
            any(.plan.overwritten_by_image[]?;
                .path == "/etc/bootc-tmt-merge/conflict.conf" and
                .action == "image_entry_overwrote_host_entry") and
            (.completed.overwritten_by_image | length) == 0 and
            any(.plan.added_host_only_paths[]?;
                .path == "/etc/bootc-tmt-merge/admin-only.conf" and
                .action == "added_from_host") and
            any(.completed.added_host_only_paths[]?;
                .path == "/etc/bootc-tmt-merge/admin-only.conf" and
                .action == "added_from_host") and
            any(.plan.account_file_merges[]?;
                .path == "/etc/group" and .action == "merged_account_file" and
                .image_sha256 == $image_group_digest) and
            any(.completed.account_file_merges[]?;
                .path == "/etc/group" and .action == "merged_account_file" and
                .image_sha256 == $image_group_digest) and
            any(.plan.preserved_host_directory_metadata[]?;
                .path == "/etc/bootc-tmt-merge" and
                .action == "preserved_host_directory_metadata") and
            any(.completed.preserved_host_directory_metadata[]?;
                .path == "/etc/bootc-tmt-merge" and
                .action == "preserved_host_directory_metadata") and
            (.plan.install_generated_entries_superseded | length) == 0 and
            (.completed.install_generated_entries_superseded | length) == 0
        ' "$report"

        # The package-mode guest's /var/tmp/tmt workdir is not part of the
        # migration. Stage it under the new stateroot var before reboot so TMT
        # can reconnect and synchronize its plan data there.
        test -d /var/tmp/tmt
        test ! -L /var/tmp/tmt
        case "$TMT_PLAN_DATA" in
            /var/tmp/tmt/*) ;;
            *)
                printf 'Expected TMT_PLAN_DATA below /var/tmp/tmt (got %s)\n' "$TMT_PLAN_DATA" >&2
                exit 1
                ;;
        esac
        plan_sentinel="$TMT_PLAN_DATA/$workdir_sentinel_name"
        test ! -e "$plan_sentinel"
        printf '%s\n' merge-etc-workdir-persistence-sentinel > "$plan_sentinel"
        test ! -e "$stateroot_var/tmp/tmt"
        install -d -m 0755 "$stateroot_var/tmp"
        cp -a -- /var/tmp/tmt "$stateroot_var/tmp/"
        staged_plan_sentinel="$stateroot_var/tmp/tmt/${TMT_PLAN_DATA#/var/tmp/tmt/}/$workdir_sentinel_name"
        test "$(<"$staged_plan_sentinel")" = merge-etc-workdir-persistence-sentinel
        cmp -- "$plan_sentinel" "$staged_plan_sentinel"

        bootc status
        tmt-reboot -c 'systemctl reboot'
        ;;
    1)
        test -e /run/ostree-booted
        booted_image=$(bootc status --json | jq -r '.status.booted.image.image.image')
        test "$booted_image" = "$target_image"
        test "$(<"$etc_dir/default.conf")" = image-default
        test "$(<"$etc_dir/conflict.conf")" = image-conflict
        ! grep -Fqx -- host-conflict "$etc_dir/conflict.conf"
        test "$(<"$etc_dir/admin-only.conf")" = admin-only
        test "$(<"$etc_dir/image-only.conf")" = image-only
        test "$(stat -c '%a' -- "$etc_dir")" = 700
        grep -Fqx -- "$fstab_sentinel" /etc/fstab
        test "$(<"$TMT_PLAN_DATA/$workdir_sentinel_name")" = merge-etc-workdir-persistence-sentinel
        bootc status
        ;;
    *)
        printf 'Unexpected TMT_REBOOT_COUNT=%s\n' "$TMT_REBOOT_COUNT" >&2
        exit 1
        ;;
esac
