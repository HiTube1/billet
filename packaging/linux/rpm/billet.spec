Name:           billet
Version:        0.2.0
Release:        1%{?dist}
Summary:        Billet systems programming language compiler and Anvil package manager

License:        MIT OR Apache-2.0
URL:            https://github.com/HiTube1/billet
BuildArch:      x86_64

%description
Billet is a zero-dependency, memory-safe-by-default systems programming language
with native x86-64 ELF64/PE32+ code generation, bltL library interfaces, C FFI,
and the Anvil package manager.

%install
mkdir -p %{buildroot}/usr/local/lib/billet/bin
mkdir -p %{buildroot}/usr/local/lib/billet/lib/std
mkdir -p %{buildroot}/usr/local/lib/billet/lib/runtime
mkdir -p %{buildroot}/usr/local/lib/billet/assets
mkdir -p %{buildroot}/usr/local/bin

install -m 0755 target/release/billet %{buildroot}/usr/local/lib/billet/bin/billet
install -m 0755 target/release/anvil %{buildroot}/usr/local/lib/billet/bin/anvil
cp lib/std/*.bltl lib/std/*.blt %{buildroot}/usr/local/lib/billet/lib/std/
cp lib/runtime/*.bltl lib/runtime/*.blt %{buildroot}/usr/local/lib/billet/lib/runtime/
cp assets/*.png %{buildroot}/usr/local/lib/billet/assets/

ln -sf /usr/local/lib/billet/bin/billet %{buildroot}/usr/local/bin/billet
ln -sf /usr/local/lib/billet/bin/anvil %{buildroot}/usr/local/bin/anvil

%files
/usr/local/lib/billet
/usr/local/bin/billet
/usr/local/bin/anvil
