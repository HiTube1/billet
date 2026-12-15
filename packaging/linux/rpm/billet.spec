%global debug_package %{nil}
%global __os_install_post %{nil}

Name:           billet
Version:        0.2.3
Release:        1%{?dist}
Summary:        Billet systems programming language, bltL standard library, and Anvil package manager

License:        MIT OR Apache-2.0
URL:            https://github.com/HiTube1/billet
Source0:        billet-v%{version}-linux-x86_64-musl.tar.gz
AutoReqProv:    no

%description
Billet is a cleanroom, zero-dependency x86-64 systems programming language
featuring typed bltL library interfaces, C FFI, and the Anvil package manager.

%prep
%setup -q -n billet-v%{version}-linux-x86_64-musl

%install
rm -rf %{buildroot}
mkdir -p %{buildroot}%{_bindir}
mkdir -p %{buildroot}/usr/lib/billet
mkdir -p %{buildroot}%{_docdir}/%{name}
mkdir -p %{buildroot}/usr/share/mime/packages
mkdir -p %{buildroot}/usr/share/icons/hicolor/256x256/mimetypes
mkdir -p %{buildroot}/etc/ld.so.conf.d

install -m 0755 bin/billet %{buildroot}%{_bindir}/billet
install -m 0755 bin/anvil %{buildroot}%{_bindir}/anvil
cp -R lib %{buildroot}/usr/lib/billet/lib
cp -R docs %{buildroot}%{_docdir}/%{name}/docs
cp -R examples %{buildroot}%{_docdir}/%{name}/examples
install -m 0644 README.md %{buildroot}%{_docdir}/%{name}/README.md
install -m 0644 LICENSE-MIT %{buildroot}%{_docdir}/%{name}/LICENSE-MIT
install -m 0644 LICENSE-APACHE %{buildroot}%{_docdir}/%{name}/LICENSE-APACHE
install -m 0644 CHANGELOG.md %{buildroot}%{_docdir}/%{name}/CHANGELOG.md

install -m 0644 share/mime/packages/billet.xml %{buildroot}/usr/share/mime/packages/billet.xml
install -m 0644 share/icons/hicolor/256x256/mimetypes/text-x-billet.png %{buildroot}/usr/share/icons/hicolor/256x256/mimetypes/text-x-billet.png
install -m 0644 share/icons/hicolor/256x256/mimetypes/text-x-billet-library.png %{buildroot}/usr/share/icons/hicolor/256x256/mimetypes/text-x-billet-library.png

printf '/usr/lib/billet/lib/runtime\n' > %{buildroot}/etc/ld.so.conf.d/billet.conf
chmod 0644 %{buildroot}/etc/ld.so.conf.d/billet.conf

%post
/sbin/ldconfig || :
if command -v update-mime-database >/dev/null 2>&1; then
    update-mime-database /usr/share/mime >/dev/null 2>&1 || :
fi
if command -v gtk-update-icon-cache >/dev/null 2>&1; then
    gtk-update-icon-cache -f -t /usr/share/icons/hicolor >/dev/null 2>&1 || :
fi

%postun
/sbin/ldconfig || :
if command -v update-mime-database >/dev/null 2>&1; then
    update-mime-database /usr/share/mime >/dev/null 2>&1 || :
fi
if command -v gtk-update-icon-cache >/dev/null 2>&1; then
    gtk-update-icon-cache -f -t /usr/share/icons/hicolor >/dev/null 2>&1 || :
fi

%files
%{_bindir}/billet
%{_bindir}/anvil
%dir /usr/lib/billet
%dir /usr/lib/billet/lib
%dir /usr/lib/billet/lib/std
%dir /usr/lib/billet/lib/sys
%dir /usr/lib/billet/lib/runtime
%dir %{_docdir}/%{name}
/usr/lib/billet/lib/std/*
/usr/lib/billet/lib/sys/*
/usr/lib/billet/lib/runtime/*
/usr/share/mime/packages/billet.xml
/usr/share/icons/hicolor/256x256/mimetypes/text-x-billet.png
/usr/share/icons/hicolor/256x256/mimetypes/text-x-billet-library.png
%config(noreplace) /etc/ld.so.conf.d/billet.conf
%doc %{_docdir}/%{name}/README.md
%doc %{_docdir}/%{name}/CHANGELOG.md
%doc %{_docdir}/%{name}/docs
%doc %{_docdir}/%{name}/examples
%license %{_docdir}/%{name}/LICENSE-MIT
%license %{_docdir}/%{name}/LICENSE-APACHE
