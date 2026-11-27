# 제3자 소프트웨어 고지 (SADE v1.0.3)

이 설치 파일에는 아래 오픈소스 소프트웨어가 포함되어 있습니다. 각 소프트웨어의 저작권은 해당 저작권자에게 있으며, 각자의 라이선스 조건에 따라 배포됩니다.

- 목록은 설치 파일의 컨테이너 이미지를 Syft로 분석해 만든 SBOM(`sbom/` 폴더, CycloneDX 형식)에서 뽑았습니다.
- 라이선스 전문은 각 이미지 안의 패키지 설치 경로(예: `/usr/share/doc/<패키지>/copyright`, `/usr/share/licenses/`, Python 패키지의 `*.dist-info/`)에 함께 들어 있습니다.
- GPL, LGPL, MPL 등 소스 공개 조건이 있는 구성요소는 각 프로젝트의 공식 저장소와 배포판 소스 저장소(Alpine aports, Debian sources)에서 같은 버전의 소스를 받을 수 있습니다. 소스 사본이 필요하시면 SADE 팀에 요청해 주십시오.
- "확인 필요"는 자동 분석으로 라이선스를 읽지 못한 항목입니다. 해당 패키지의 공식 배포처에서 확인할 수 있습니다.

## 라이선스별 구성요소 수 (전체 이미지 합계)

여러 라이선스가 함께 적용되는 구성요소는 각 라이선스에 한 번씩 셉니다. 상위 20개만 적고, 전체는 이미지별 표에 있습니다.

| 라이선스 | 구성요소 수 |
|---|---|
| GPL-2.0-only | 212 |
| GPL-2.0-or-later | 172 |
| BSD-3-Clause | 135 |
| GPL-3.0-only | 102 |
| GPL-3.0-or-later | 96 |
| MIT | 94 |
| public-domain | 90 |
| LGPL-2.1-only | 84 |
| LGPL-2.1-or-later | 78 |
| LGPL-2.0-or-later | 68 |
| BSD-2-Clause | 67 |
| LGPL-2.0-only | 60 |
| Expat | 57 |
| LGPL-3.0-or-later | 53 |
| LGPL-3.0-only | 52 |
| ISC | 49 |
| LGPL | 45 |
| Apache-2.0 | 44 |
| X11 | 44 |
| GPL-1.0-only | 36 |

## SADE 대시보드 (sade-frontend)

구성요소 69개

| 이름 | 버전 | 종류 | 라이선스 |
|---|---|---|---|
| alpine-baselayout | 3.6.8-r1 | Alpine 패키지 | GPL-2.0-only |
| alpine-baselayout-data | 3.6.8-r1 | Alpine 패키지 | GPL-2.0-only |
| alpine-keys | 2.5-r0 | Alpine 패키지 | MIT |
| alpine-release | 3.21.3-r0 | Alpine 패키지 | MIT |
| aom-libs | 3.11.0-r0 | Alpine 패키지 | AND / BSD-2-Clause / custom |
| apk-tools | 2.14.6-r3 | Alpine 패키지 | GPL-2.0-only |
| brotli-libs | 1.1.0-r2 | Alpine 패키지 | MIT |
| busybox | 1.37.0-r12 | Alpine 패키지 | GPL-2.0-only |
| busybox-binsh | 1.37.0-r12 | Alpine 패키지 | GPL-2.0-only |
| c-ares | 1.34.5-r0 | Alpine 패키지 | MIT |
| ca-certificates | 20241121-r1 | Alpine 패키지 | MPL-2.0 AND MIT |
| ca-certificates-bundle | 20241121-r1 | Alpine 패키지 | MPL-2.0 AND MIT |
| curl | 8.12.1-r1 | Alpine 패키지 | curl |
| fontconfig | 2.15.0-r1 | Alpine 패키지 | MIT |
| freetype | 2.13.3-r0 | Alpine 패키지 | FTL OR GPL-2.0-or-later |
| geoip | 1.6.12-r5 | Alpine 패키지 | LGPL-2.1-or-later |
| gettext-envsubst | 0.22.5-r0 | Alpine 패키지 | GPL-3.0-or-later AND LGPL-2.1-or-later AND MIT |
| libavif | 1.0.4-r0 | Alpine 패키지 | BSD-2-Clause |
| libbsd | 0.12.2-r0 | Alpine 패키지 | BSD-3-Clause |
| libbz2 | 1.0.8-r6 | Alpine 패키지 | bzip2-1.0.6 |
| libcrypto3 | 3.3.7-r2 | Alpine 패키지 | Apache-2.0 |
| libcurl | 8.12.1-r1 | Alpine 패키지 | curl |
| libdav1d | 1.5.0-r0 | Alpine 패키지 | BSD-2-Clause |
| libedit | 20240808.3.1-r0 | Alpine 패키지 | BSD-3-Clause |
| libexpat | 2.7.0-r0 | Alpine 패키지 | MIT |
| libgcrypt | 1.10.3-r1 | Alpine 패키지 | LGPL-2.1-or-later AND GPL-2.0-or-later |
| libgd | 2.3.3-r9 | Alpine 패키지 | GD |
| libgpg-error | 1.51-r0 | Alpine 패키지 | GPL-2.0-or-later AND LGPL-2.1-or-later |
| libice | 1.1.1-r6 | Alpine 패키지 | X11 |
| libidn2 | 2.3.7-r0 | Alpine 패키지 | GPL-2.0-or-later OR LGPL-3.0-or-later |
| libintl | 0.22.5-r0 | Alpine 패키지 | LGPL-2.1-or-later |
| libjpeg-turbo | 3.0.4-r0 | Alpine 패키지 | BSD-3-Clause AND IJG AND Zlib |
| libmd | 1.1.0-r0 | Alpine 패키지 | AND / BSD-2-Clause / BSD-3-Clause / Beerware / Domain / ISC / Public |
| libncursesw | 6.5_p20241006-r3 | Alpine 패키지 | X11 |
| libpng | 1.6.47-r0 | Alpine 패키지 | Libpng |
| libpsl | 0.21.5-r3 | Alpine 패키지 | MIT |
| libsharpyuv | 1.4.0-r0 | Alpine 패키지 | BSD-3-Clause |
| libsm | 1.2.4-r4 | Alpine 패키지 | MIT |
| libssl3 | 3.3.7-r2 | Alpine 패키지 | Apache-2.0 |
| libunistring | 1.2-r0 | Alpine 패키지 | GPL-2.0-or-later OR LGPL-3.0-or-later |
| libuuid | 2.40.4-r1 | Alpine 패키지 | BSD-3-Clause |
| libwebp | 1.4.0-r0 | Alpine 패키지 | BSD-3-Clause |
| libx11 | 1.8.10-r0 | Alpine 패키지 | X11 |
| libxau | 1.0.11-r4 | Alpine 패키지 | MIT |
| libxcb | 1.16.1-r0 | Alpine 패키지 | MIT |
| libxdmcp | 1.1.5-r1 | Alpine 패키지 | MIT |
| libxext | 1.3.6-r2 | Alpine 패키지 | MIT |
| libxml2 | 2.13.4-r5 | Alpine 패키지 | MIT |
| libxpm | 3.5.17-r0 | Alpine 패키지 | X11 |
| libxslt | 1.1.42-r2 | Alpine 패키지 | X11 |
| libxt | 1.3.1-r0 | Alpine 패키지 | MIT |
| musl | 1.2.5-r9 | Alpine 패키지 | MIT |
| musl-utils | 1.2.5-r9 | Alpine 패키지 | MIT AND BSD-2-Clause AND GPL-2.0-or-later |
| ncurses-terminfo-base | 6.5_p20241006-r3 | Alpine 패키지 | X11 |
| nghttp2-libs | 1.64.0-r0 | Alpine 패키지 | MIT |
| nginx | 1.27.5-r1 | Alpine 패키지 | 2-clause / BSD-like / license |
| nginx-module-geoip | 1.27.5-r1 | Alpine 패키지 | 2-clause / BSD-like / license |
| nginx-module-image-filter | 1.27.5-r1 | Alpine 패키지 | 2-clause / BSD-like / license |
| nginx-module-njs | 1.27.5.0.8.10-r1 | Alpine 패키지 | 2-clause / BSD-like / license |
| nginx-module-xslt | 1.27.5-r1 | Alpine 패키지 | 2-clause / BSD-like / license |
| openssl | 3.3.7-r2 | Alpine 패키지 | Apache-2.0 |
| pcre2 | 10.43-r0 | Alpine 패키지 | BSD-3-Clause |
| scanelf | 1.3.8-r1 | Alpine 패키지 | GPL-2.0-only |
| ssl_client | 1.37.0-r12 | Alpine 패키지 | GPL-2.0-only |
| tiff | 4.7.0-r0 | Alpine 패키지 | libtiff |
| tzdata | 2025b-r0 | Alpine 패키지 | Public-Domain |
| xz-libs | 5.6.3-r1 | Alpine 패키지 | 0BSD / AND / GPL-2.0-or-later / LGPL-2.1-or-later / Public-Domain |
| zlib | 1.3.1-r2 | Alpine 패키지 | Zlib |
| zstd-libs | 1.5.6-r2 | Alpine 패키지 | BSD-3-Clause OR GPL-2.0-or-later |

## SADE 백엔드 (sade-backend)

구성요소 150개

| 이름 | 버전 | 종류 | 라이선스 |
|---|---|---|---|
| python | 3.12.16 | 실행 파일 | PSF-2.0 |
| adduser | 3.152 | Debian 패키지 | GPL-2.0-only / GPL-2.0-or-later |
| apt | 3.0.4 | Debian 패키지 | BSD-3-Clause / Expat / GPL-2.0-only / GPL-2.0-or-later / curl |
| base-files | 13.8+deb13u8 | Debian 패키지 | GPL-2.0-only / GPL-2.0-or-later / verbatim |
| base-passwd | 3.6.7 | Debian 패키지 | GPL-2.0-only / public-domain |
| bash | 5.2.37-2+b10 | Debian 패키지 | BSD-4-Clause-UC / GFDL-1.3-only / GFDL-NIV-1.3 / GPL-2.0-only / GPL-2.0-or-later / GPL-3.0-only / GPL-3.0-or-later / Latex2e / MIT-like / permissive |
| bsdutils | 1:2.41.5-0+deb13u1 | Debian 패키지 | BSD-2-Clause / BSD-3-Clause / BSD-4-Clause / BSLA / Expat / GPL-2.0-only / GPL-2.0-or-later / GPL-3.0-only / GPL-3.0-or-later / ISC / LGPL / LGPL-2.0-only / LGPL-2.0-or-later / LGPL-2.1-only / LGPL-2.1-or-later / LGPL-3.0-only / LGPL-3.0-or-later / public-domain |
| ca-certificates | 20250419+deb13u1 | Debian 패키지 | GPL-2.0-only / GPL-2.0-or-later / MPL-2.0 |
| coreutils | 9.7-3 | Debian 패키지 | BSD-4-Clause-UC / FSFULLR / GFDL-1.3-only / GFDL-NIV-1.3 / GPL-3.0-only / GPL-3.0-or-later / ISC |
| dash | 0.5.12-12 | Debian 패키지 | BSD-3-Clause / GPL-2.0-only / GPL-2.0-or-later / public-domain |
| debconf | 1.5.91 | Debian 패키지 | BSD-2-Clause |
| debian-archive-keyring | 2025.1 | Debian 패키지 | GPL |
| debianutils | 5.23.2 | Debian 패키지 | GPL-2.0-only / GPL-2.0-or-later / SMAIL-GPL / public-domain |
| diffutils | 1:3.10-4 | Debian 패키지 | FSFAP / FSFULLR / GFDL-1.3-only / GFDL-NIV-1.3 / GPL-2.0-only / GPL-2.0-or-later / GPL-3.0-only / GPL-3.0-or-later / LGPL-2.0-only / LGPL-2.0-or-later / LGPL-2.1-only / LGPL-2.1-or-later / LGPL-3.0-only / LGPL-3.0-or-later / X11 / public-domain |
| dpkg | 1.22.22 | Debian 패키지 | GPL-2.0-only / GPL-2.0-or-later / public-domain-s-s-d |
| findutils | 4.10.0-3 | Debian 패키지 | BSD-3-Clause / FSFAP / FSFULLR / GFDL-1.3-only / GFDL-NIV-1.3+ / GPL / GPL-2.0-only / GPL-2.0-or-later / GPL-3.0-only / GPL-3.0-or-later / ISC / LGPL / LGPL-2.0-only / LGPL-2.0-or-later / LGPL-2.1-only / LGPL-2.1-or-later / LGPL-3.0-only / LGPL-3.0-or-later / X11 / public-domain |
| gcc-14-base | 14.2.0-19 | Debian 패키지 | Artistic / GFDL-1.2-only / GPL / GPL-3.0-only / LGPL |
| grep | 3.11-4 | Debian 패키지 | GPL-3.0-only / GPL-3.0-or-later |
| gzip | 1.13-1+deb13u1 | Debian 패키지 | FSF-manpages / GFDL-1.3+-no-invariant / GFDL-3 / GPL-3.0-only / GPL-3.0-or-later |
| hostname | 3.25 | Debian 패키지 | GPL-2.0-only |
| init-system-helpers | 1.69~deb13u1 | Debian 패키지 | BSD-3-Clause / GPL-2.0-only / GPL-2.0-or-later |
| libacl1 | 2.3.2-2+b1 | Debian 패키지 | GPL-2.0-only / GPL-2.0-or-later / LGPL-2.0-or-later / LGPL-2.1-only |
| libapt-pkg7.0 | 3.0.4 | Debian 패키지 | BSD-3-Clause / Expat / GPL-2.0-only / GPL-2.0-or-later / curl |
| libattr1 | 1:2.5.2-3 | Debian 패키지 | GPL-2.0-only / GPL-2.0-or-later / LGPL-2.0-or-later / LGPL-2.1-only |
| libaudit-common | 1:4.0.2-2+deb13u1 | Debian 패키지 | GPL-1.0-only / GPL-2.0-only / LGPL-2.1-only |
| libaudit1 | 1:4.0.2-2+deb13u1 | Debian 패키지 | GPL-1.0-only / GPL-2.0-only / LGPL-2.1-only |
| libblkid1 | 2.41.5-0+deb13u1 | Debian 패키지 | BSD-2-Clause / BSD-3-Clause / BSD-4-Clause / BSLA / Expat / GPL-2.0-only / GPL-2.0-or-later / GPL-3.0-only / GPL-3.0-or-later / ISC / LGPL / LGPL-2.0-only / LGPL-2.0-or-later / LGPL-2.1-only / LGPL-2.1-or-later / LGPL-3.0-only / LGPL-3.0-or-later / public-domain |
| libbsd0 | 0.12.2-2 | Debian 패키지 | BSD-2-Clause / BSD-2-clause-author / BSD-2-clause-verbatim / BSD-3-Clause / BSD-3-clause-John-Birrell / BSD-3-clause-Regents / BSD-3-clause-author / BSD-5-clause-Peter-Wemm / Beerware / Expat / ISC / ISC-Original / public-domain |
| libbz2-1.0 | 1.0.8-6 | Debian 패키지 | BSD-variant / GPL-2.0-only |
| libc-bin | 2.41-12+deb13u5 | Debian 패키지 | BSD-2-Clause / BSD-3-clause-Berkeley / BSD-3-clause-Carnegie / BSD-3-clause-Oracle / BSD-3-clause-WIDE / BSD-like-Spencer / BSL-1.0 / CORE-MATH / Carnegie / DEC / FSFAP / GPL-2.0-only / GPL-2.0-or-later / GPL-2+-with-link-exception / GPL-3.0-only / GPL-3.0-or-later / IBM / ISC / Inner-Net / LGPL-2.0-only / LGPL-2.0-or-later / LGPL-2.1-only / LGPL-2.1-or-later / LGPL-2.1+-with-link-exception / LGPL-3.0-only / LGPL-3.0-or-later / MIT-like-Lord / PCRE / SunPro / Unicode-DFS-2016 / Univ-Coimbra / public-domain |
| libc6 | 2.41-12+deb13u5 | Debian 패키지 | BSD-2-Clause / BSD-3-clause-Berkeley / BSD-3-clause-Carnegie / BSD-3-clause-Oracle / BSD-3-clause-WIDE / BSD-like-Spencer / BSL-1.0 / CORE-MATH / Carnegie / DEC / FSFAP / GPL-2.0-only / GPL-2.0-or-later / GPL-2+-with-link-exception / GPL-3.0-only / GPL-3.0-or-later / IBM / ISC / Inner-Net / LGPL-2.0-only / LGPL-2.0-or-later / LGPL-2.1-only / LGPL-2.1-or-later / LGPL-2.1+-with-link-exception / LGPL-3.0-only / LGPL-3.0-or-later / MIT-like-Lord / PCRE / SunPro / Unicode-DFS-2016 / Univ-Coimbra / public-domain |
| libcap-ng0 | 0.8.5-4+b1 | Debian 패키지 | GPL-2.0-only / GPL-2.0-or-later / GPL-3.0-only / LGPL-2.1-only / LGPL-2.1-or-later |
| libcap2 | 1:2.75-10+deb13u1+b3 | Debian 패키지 | BSD-3-Clause / GPL-2.0-only / GPL-2.0-or-later |
| libcrypt1 | 1:4.4.38-1 | Debian 패키지 | LGPL-2.1-or-later |
| libdb5.3t64 | 5.3.28+dfsg2-9 | Debian 패키지 | Artistic / BSD-3-Clause / BSD-3-clause-fjord / GPL / GPL-3.0-only / MIT-old / MS-PL / Sleepycat / TCL-like / X11 / Zlib |
| libdebconfclient0 | 0.280 | Debian 패키지 | BSD-2-Clause / GPL-2.0-only / GPL-2.0-or-later |
| libffi8 | 3.4.8-2 | Debian 패키지 | Expat / GPL / GPL-2.0-or-later / GPL-3.0-or-later / MPL-1.1 / X11 / public-domain |
| libgcc-s1 | 14.2.0-19 | Debian 패키지 | Artistic / GFDL-1.2-only / GPL / GPL-3.0-only / LGPL |
| libgdbm6t64 | 1.24-2 | Debian 패키지 | GFDL-NIV-1.3+ / GPL-2.0-only / GPL-2.0-or-later / GPL-3.0-only / GPL-3.0-or-later |
| libgmp10 | 2:6.3.0+dfsg-3 | Debian 패키지 | GPL-2.0-only / GPL-2.0-or-later / GPL-3.0-only / GPL-3.0-or-later / LGPL-3.0-only / LGPL-3.0-or-later |
| libhogweed6t64 | 3.10.1-1 | Debian 패키지 | Expat / GAP / GPL / GPL-2.0-only / GPL-2.0-or-later / GPL-3.0-or-later / LGPL / LGPL-2.0-only / LGPL-2.0-or-later / LGPL-3.0-or-later / public-domain |
| liblastlog2-2 | 2.41.5-0+deb13u1 | Debian 패키지 | BSD-2-Clause / BSD-3-Clause / BSD-4-Clause / BSLA / Expat / GPL-2.0-only / GPL-2.0-or-later / GPL-3.0-only / GPL-3.0-or-later / ISC / LGPL / LGPL-2.0-only / LGPL-2.0-or-later / LGPL-2.1-only / LGPL-2.1-or-later / LGPL-3.0-only / LGPL-3.0-or-later / public-domain |
| liblz4-1 | 1.10.0-4 | Debian 패키지 | BSD-2-Clause / GPL-2.0-only / GPL-2.0-or-later |
| liblzma5 | 5.8.1-1+deb13u2 | Debian 패키지 | 0BSD / FSFUL / FSFULLR / GPL-2.0-only / GPL-2.0-or-later / GPL-3.0-only / GPL-3.0-or-later-WITH-Autoconf-exception-macro / LGPL-2.1-only / LGPL-2.1-or-later / PD / PD-debian / noderivs / permissive-nowarranty |
| libmd0 | 1.1.0-2+b1 | Debian 패키지 | BSD-2-Clause / BSD-3-Clause / BSD-3-clause-Aaron-D-Gifford / Beerware / ISC / public-domain-md4 / public-domain-md5 / public-domain-sha1 |
| libmount1 | 2.41.5-0+deb13u1 | Debian 패키지 | BSD-2-Clause / BSD-3-Clause / BSD-4-Clause / BSLA / Expat / GPL-2.0-only / GPL-2.0-or-later / GPL-3.0-only / GPL-3.0-or-later / ISC / LGPL / LGPL-2.0-only / LGPL-2.0-or-later / LGPL-2.1-only / LGPL-2.1-or-later / LGPL-3.0-only / LGPL-3.0-or-later / public-domain |
| libncursesw6 | 6.5+20250216-2 | Debian 패키지 | BSD-3-Clause / MIT/X11 / X11 |
| libnettle8t64 | 3.10.1-1 | Debian 패키지 | Expat / GAP / GPL / GPL-2.0-only / GPL-2.0-or-later / GPL-3.0-or-later / LGPL / LGPL-2.0-only / LGPL-2.0-or-later / LGPL-3.0-or-later / public-domain |
| libpam-modules | 1.7.0-5 | Debian 패키지 | BSD-3-Clause / BSD-tcp_wrappers / Beerware / GPL-1.0-only / GPL-2.0-only / GPL-2.0-or-later / GPL-3.0-only / GPL-3.0-or-later / LGPL-2.0-only / LGPL-2.0-or-later / public-domain |
| libpam-modules-bin | 1.7.0-5 | Debian 패키지 | BSD-3-Clause / BSD-tcp_wrappers / Beerware / GPL-1.0-only / GPL-2.0-only / GPL-2.0-or-later / GPL-3.0-only / GPL-3.0-or-later / LGPL-2.0-only / LGPL-2.0-or-later / public-domain |
| libpam-runtime | 1.7.0-5 | Debian 패키지 | BSD-3-Clause / BSD-tcp_wrappers / Beerware / GPL-1.0-only / GPL-2.0-only / GPL-2.0-or-later / GPL-3.0-only / GPL-3.0-or-later / LGPL-2.0-only / LGPL-2.0-or-later / public-domain |
| libpam0g | 1.7.0-5 | Debian 패키지 | BSD-3-Clause / BSD-tcp_wrappers / Beerware / GPL-1.0-only / GPL-2.0-only / GPL-2.0-or-later / GPL-3.0-only / GPL-3.0-or-later / LGPL-2.0-only / LGPL-2.0-or-later / public-domain |
| libpcre2-8-0 | 10.46-1~deb13u3 | Debian 패키지 | BSD-2-Clause / BSD-3-Clause / BSD-3-clause-Cambridge / X11 / public-domain |
| libreadline8t64 | 8.2-6 | Debian 패키지 | GFDL / GFDL-NIV-1.3+ / GPL-2.0-only / GPL-2.0-or-later / GPL-3.0-only / GPL-3.0-or-later / ISC-no-attribution |
| libseccomp2 | 2.6.0-2 | Debian 패키지 | LGPL-2.1-only |
| libselinux1 | 3.8.1-1 | Debian 패키지 | GPL-2.0-only / public-domain |
| libsemanage-common | 3.8.1-1 | Debian 패키지 | GPL-2.0-only / LGPL-2.1-only / LGPL-2.1-or-later |
| libsemanage2 | 3.8.1-1 | Debian 패키지 | GPL-2.0-only / LGPL-2.1-only / LGPL-2.1-or-later |
| libsepol2 | 3.8.1-1 | Debian 패키지 | GPL-2.0-only / GPL-2.0-or-later / LGPL-2.1-only / LGPL-2.1-or-later / Zlib |
| libsmartcols1 | 2.41.5-0+deb13u1 | Debian 패키지 | BSD-2-Clause / BSD-3-Clause / BSD-4-Clause / BSLA / Expat / GPL-2.0-only / GPL-2.0-or-later / GPL-3.0-only / GPL-3.0-or-later / ISC / LGPL / LGPL-2.0-only / LGPL-2.0-or-later / LGPL-2.1-only / LGPL-2.1-or-later / LGPL-3.0-only / LGPL-3.0-or-later / public-domain |
| libsqlite3-0 | 3.46.1-7+deb13u2 | Debian 패키지 | GPL-2.0-only / GPL-2.0-or-later / public-domain |
| libssl3t64 | 3.5.9-1~deb13u1 | Debian 패키지 | Apache-2.0 / Artistic / GPL-1.0-only / GPL-1.0-or-later |
| libstdc++6 | 14.2.0-19 | Debian 패키지 | Artistic / GFDL-1.2-only / GPL / GPL-3.0-only / LGPL |
| libsystemd0 | 257.13-1~deb13u1 | Debian 패키지 | CC0-1.0 / Expat / GPL-2.0-only / GPL-2.0-or-later / LGPL-2.1-only / LGPL-2.1-or-later / public-domain |
| libtinfo6 | 6.5+20250216-2 | Debian 패키지 | BSD-3-Clause / MIT/X11 / X11 |
| libudev1 | 257.13-1~deb13u1 | Debian 패키지 | CC0-1.0 / Expat / GPL-2.0-only / GPL-2.0-or-later / LGPL-2.1-only / LGPL-2.1-or-later / public-domain |
| libuuid1 | 2.41.5-0+deb13u1 | Debian 패키지 | BSD-2-Clause / BSD-3-Clause / BSD-4-Clause / BSLA / Expat / GPL-2.0-only / GPL-2.0-or-later / GPL-3.0-only / GPL-3.0-or-later / ISC / LGPL / LGPL-2.0-only / LGPL-2.0-or-later / LGPL-2.1-only / LGPL-2.1-or-later / LGPL-3.0-only / LGPL-3.0-or-later / public-domain |
| libxxhash0 | 0.8.3-2 | Debian 패키지 | BSD-2-Clause / GPL-2.0-only / GPL-2.0-or-later |
| libzstd1 | 1.5.7+dfsg-1 | Debian 패키지 | BSD-3-Clause / Expat / GPL-2.0-only / Zlib |
| login | 1:4.16.0-2+really2.41.5-0+deb13u1 | Debian 패키지 | BSD-2-Clause / BSD-3-Clause / BSD-4-Clause / BSLA / Expat / GPL-2.0-only / GPL-2.0-or-later / GPL-3.0-only / GPL-3.0-or-later / ISC / LGPL / LGPL-2.0-only / LGPL-2.0-or-later / LGPL-2.1-only / LGPL-2.1-or-later / LGPL-3.0-only / LGPL-3.0-or-later / public-domain |
| login.defs | 1:4.17.4-2 | Debian 패키지 | BSD-3-Clause / GPL-1.0-only / GPL-2.0-only / GPL-2.0-or-later |
| mawk | 1.3.4.20250131-1 | Debian 패키지 | CC-BY-3.0 / GPL-2.0-only / X11 |
| mount | 2.41.5-0+deb13u1 | Debian 패키지 | BSD-2-Clause / BSD-3-Clause / BSD-4-Clause / BSLA / Expat / GPL-2.0-only / GPL-2.0-or-later / GPL-3.0-only / GPL-3.0-or-later / ISC / LGPL / LGPL-2.0-only / LGPL-2.0-or-later / LGPL-2.1-only / LGPL-2.1-or-later / LGPL-3.0-only / LGPL-3.0-or-later / public-domain |
| ncurses-base | 6.5+20250216-2 | Debian 패키지 | BSD-3-Clause / MIT/X11 / X11 |
| ncurses-bin | 6.5+20250216-2 | Debian 패키지 | BSD-3-Clause / MIT/X11 / X11 |
| netbase | 6.5 | Debian 패키지 | GPL-2.0-only |
| openssl | 3.5.9-1~deb13u1 | Debian 패키지 | Apache-2.0 / Artistic / GPL-1.0-only / GPL-1.0-or-later |
| openssl-provider-legacy | 3.5.9-1~deb13u1 | Debian 패키지 | Apache-2.0 / Artistic / GPL-1.0-only / GPL-1.0-or-later |
| passwd | 1:4.17.4-2 | Debian 패키지 | BSD-3-Clause / GPL-1.0-only / GPL-2.0-only / GPL-2.0-or-later |
| perl-base | 5.40.1-6+deb13u1 | Debian 패키지 | Artistic / Artistic-2.0 / Artistic-dist / BSD-3-Clause / BSD-3-clause-GENERIC / BSD-3-clause-with-weird-numbering / BSD-4-clause-POWERDOG / BZIP / DONT-CHANGE-THE-GPL / Expat / FSFAP / GPL-1.0-only / GPL-1.0-or-later / GPL-2.0-only / GPL-2.0-or-later / GPL-3+-WITH-BISON-EXCEPTION / LGPL-2.1-only / REGCOMP / REGCOMP, / SDBM-PUBLIC-DOMAIN / TEXT-TABS / Unicode / Zlib |
| readline-common | 8.2-6 | Debian 패키지 | GFDL / GFDL-NIV-1.3+ / GPL-2.0-only / GPL-2.0-or-later / GPL-3.0-only / GPL-3.0-or-later / ISC-no-attribution |
| sed | 4.9-2+deb13u1 | Debian 패키지 | BSD-4-Clause-UC / BSL-1.0 / GFDL-1.3-only / GFDL-NIV-1.3+ / GPL-3.0-only / GPL-3.0-or-later / ISC / X11 / pcre |
| sqv | 1.3.0-3+b2 | Debian 패키지 | LGPL-2.0-only / LGPL-2.0-or-later |
| sysvinit-utils | 3.14-4 | Debian 패키지 | GPL-2.0-only / GPL-2.0-or-later / GPL-3.0-only / LGPL-2.1-only / LGPL-2.1-or-later |
| tar | 1.35+dfsg-3.1 | Debian 패키지 | GPL-2.0-only / GPL-2.0-or-later / GPL-3.0-only / GPL-3.0-or-later / LGPL-2.1-only / LGPL-2.1-or-later / LGPL-3.0-only / LGPL-3.0-or-later |
| tzdata | 2026f-0+deb13u1 | Debian 패키지 | public-domain |
| util-linux | 2.41.5-0+deb13u1 | Debian 패키지 | BSD-2-Clause / BSD-3-Clause / BSD-4-Clause / BSLA / Expat / GPL-2.0-only / GPL-2.0-or-later / GPL-3.0-only / GPL-3.0-or-later / ISC / LGPL / LGPL-2.0-only / LGPL-2.0-or-later / LGPL-2.1-only / LGPL-2.1-or-later / LGPL-3.0-only / LGPL-3.0-or-later / public-domain |
| zlib1g | 1:1.3.dfsg+really1.3.1-1+deb13u1 | Debian 패키지 | Zlib |
| annotated-doc | 0.0.5 | Python | MIT |
| annotated-types | 0.8.0 | Python | MIT |
| anyio | 4.15.1 | Python | MIT |
| attrs | 26.1.0 | Python | MIT |
| boto3 | 1.43.127 | Python | Apache-2.0 |
| botocore | 1.43.127 | Python | Apache-2.0 |
| certifi | 2026.10.23 | Python | MPL-2.0 |
| cffi | 2.1.1 | Python | MIT-0 |
| charset-normalizer | 3.5.2 | Python | MIT |
| click | 8.5.0 | Python | BSD-3-Clause |
| confluent-kafka | 2.16.1 | Python | Apache-2.0 |
| cryptography | 50.0.2 | Python | Apache-2.0 OR BSD-3-Clause |
| distro | 1.9.0 | Python | Apache License, Version 2.0 |
| fastapi | 0.162.0 | Python | MIT |
| google-auth | 2.62.1 | Python | Apache 2.0 |
| google-genai | 3.0.0 | Python | Apache-2.0 |
| h11 | 0.16.0 | Python | MIT |
| httpcore | 1.0.9 | Python | BSD-3-Clause |
| httpcore2 | 2.16.0 | Python | BSD-3-Clause |
| httpx | 0.28.1 | Python | BSD-3-Clause |
| httpx2 | 2.16.0 | Python | BSD-3-Clause |
| idna | 3.20 | Python | BSD-3-Clause |
| jiter | 0.19.0 | Python | MIT |
| jmespath | 1.1.0 | Python | MIT |
| jsonschema | 4.26.0 | Python | MIT |
| jsonschema-path | 0.5.0 | Python | Apache-2.0 |
| jsonschema-specifications | 2025.9.1 | Python | MIT |
| lazy-object-proxy | 1.13.0 | Python | BSD-2-Clause |
| openai | 3.48.0 | Python | Apache-2.0 |
| openapi-schema-validator | 0.9.0 | Python | BSD-3-Clause |
| openapi-spec-validator | 0.9.0 | Python | Apache-2.0 |
| opentelemetry-api | 1.45.1 | Python | Apache-2.0 |
| pathable | 0.6.0 | Python | Apache-2.0 |
| pip | 25.0.1 | Python | MIT |
| psycopg | 3.3.6 | Python | LGPL-3.0-only |
| psycopg-binary | 3.3.6 | Python | LGPL-3.0-only |
| psycopg-pool | 3.3.3 | Python | LGPL-3.0-only |
| pyasn1 | 0.6.5 | Python | BSD-2-Clause |
| pyasn1-modules | 0.4.2 | Python | BSD |
| pycparser | 3.12 | Python | BSD-3-Clause |
| pydantic | 2.14.1 | Python | MIT |
| pydantic-core | 2.50.1 | Python | MIT |
| pydantic-settings | 2.16.2 | Python | MIT |
| python-dateutil | 2.9.0.post0 | Python | Dual License |
| python-dotenv | 1.2.4 | Python | BSD-3-Clause |
| python-multipart | 0.0.33 | Python | Apache-2.0 |
| pyyaml | 6.0.3 | Python | MIT |
| referencing | 0.37.0 | Python | MIT |
| requests | 2.34.2 | Python | Apache-2.0 |
| rfc3339-validator | 0.1.4 | Python | MIT license |
| rpds-py | 2026.9.1 | Python | MIT |
| s3transfer | 0.19.3 | Python | Apache License 2.0 |
| six | 1.17.0 | Python | MIT |
| sniffio | 1.3.1 | Python | MIT OR Apache-2.0 |
| starlette | 1.10.0 | Python | BSD-3-Clause |
| tenacity | 9.1.4 | Python | Apache 2.0 |
| truststore | 0.10.5 | Python | MIT |
| typing-extensions | 4.16.0 | Python | PSF-2.0 |
| typing-inspection | 0.4.4 | Python | MIT |
| urllib3 | 2.8.0 | Python | MIT |
| uvicorn | 0.54.0 | Python | BSD-3-Clause |
| websockets | 17.4 | Python | BSD-3-Clause |

## SADE 코드 분석 워커 (sade-code-worker)

구성요소 131개

| 이름 | 버전 | 종류 | 라이선스 |
|---|---|---|---|
| python | 3.12.16 | 실행 파일 | PSF-2.0 |
| adduser | 3.152 | Debian 패키지 | GPL-2.0-only / GPL-2.0-or-later |
| apt | 3.0.4 | Debian 패키지 | BSD-3-Clause / Expat / GPL-2.0-only / GPL-2.0-or-later / curl |
| base-files | 13.8+deb13u8 | Debian 패키지 | GPL-2.0-only / GPL-2.0-or-later / verbatim |
| base-passwd | 3.6.7 | Debian 패키지 | GPL-2.0-only / public-domain |
| bash | 5.2.37-2+b10 | Debian 패키지 | BSD-4-Clause-UC / GFDL-1.3-only / GFDL-NIV-1.3 / GPL-2.0-only / GPL-2.0-or-later / GPL-3.0-only / GPL-3.0-or-later / Latex2e / MIT-like / permissive |
| bsdutils | 1:2.41.5-0+deb13u1 | Debian 패키지 | BSD-2-Clause / BSD-3-Clause / BSD-4-Clause / BSLA / Expat / GPL-2.0-only / GPL-2.0-or-later / GPL-3.0-only / GPL-3.0-or-later / ISC / LGPL / LGPL-2.0-only / LGPL-2.0-or-later / LGPL-2.1-only / LGPL-2.1-or-later / LGPL-3.0-only / LGPL-3.0-or-later / public-domain |
| ca-certificates | 20250419+deb13u1 | Debian 패키지 | GPL-2.0-only / GPL-2.0-or-later / MPL-2.0 |
| coreutils | 9.7-3 | Debian 패키지 | BSD-4-Clause-UC / FSFULLR / GFDL-1.3-only / GFDL-NIV-1.3 / GPL-3.0-only / GPL-3.0-or-later / ISC |
| dash | 0.5.12-12 | Debian 패키지 | BSD-3-Clause / GPL-2.0-only / GPL-2.0-or-later / public-domain |
| debconf | 1.5.91 | Debian 패키지 | BSD-2-Clause |
| debian-archive-keyring | 2025.1 | Debian 패키지 | GPL |
| debianutils | 5.23.2 | Debian 패키지 | GPL-2.0-only / GPL-2.0-or-later / SMAIL-GPL / public-domain |
| diffutils | 1:3.10-4 | Debian 패키지 | FSFAP / FSFULLR / GFDL-1.3-only / GFDL-NIV-1.3 / GPL-2.0-only / GPL-2.0-or-later / GPL-3.0-only / GPL-3.0-or-later / LGPL-2.0-only / LGPL-2.0-or-later / LGPL-2.1-only / LGPL-2.1-or-later / LGPL-3.0-only / LGPL-3.0-or-later / X11 / public-domain |
| dpkg | 1.22.22 | Debian 패키지 | GPL-2.0-only / GPL-2.0-or-later / public-domain-s-s-d |
| findutils | 4.10.0-3 | Debian 패키지 | BSD-3-Clause / FSFAP / FSFULLR / GFDL-1.3-only / GFDL-NIV-1.3+ / GPL / GPL-2.0-only / GPL-2.0-or-later / GPL-3.0-only / GPL-3.0-or-later / ISC / LGPL / LGPL-2.0-only / LGPL-2.0-or-later / LGPL-2.1-only / LGPL-2.1-or-later / LGPL-3.0-only / LGPL-3.0-or-later / X11 / public-domain |
| gcc-14-base | 14.2.0-19 | Debian 패키지 | Artistic / GFDL-1.2-only / GPL / GPL-3.0-only / LGPL |
| grep | 3.11-4 | Debian 패키지 | GPL-3.0-only / GPL-3.0-or-later |
| gzip | 1.13-1+deb13u1 | Debian 패키지 | FSF-manpages / GFDL-1.3+-no-invariant / GFDL-3 / GPL-3.0-only / GPL-3.0-or-later |
| hostname | 3.25 | Debian 패키지 | GPL-2.0-only |
| init-system-helpers | 1.69~deb13u1 | Debian 패키지 | BSD-3-Clause / GPL-2.0-only / GPL-2.0-or-later |
| libacl1 | 2.3.2-2+b1 | Debian 패키지 | GPL-2.0-only / GPL-2.0-or-later / LGPL-2.0-or-later / LGPL-2.1-only |
| libapt-pkg7.0 | 3.0.4 | Debian 패키지 | BSD-3-Clause / Expat / GPL-2.0-only / GPL-2.0-or-later / curl |
| libattr1 | 1:2.5.2-3 | Debian 패키지 | GPL-2.0-only / GPL-2.0-or-later / LGPL-2.0-or-later / LGPL-2.1-only |
| libaudit-common | 1:4.0.2-2+deb13u1 | Debian 패키지 | GPL-1.0-only / GPL-2.0-only / LGPL-2.1-only |
| libaudit1 | 1:4.0.2-2+deb13u1 | Debian 패키지 | GPL-1.0-only / GPL-2.0-only / LGPL-2.1-only |
| libblkid1 | 2.41.5-0+deb13u1 | Debian 패키지 | BSD-2-Clause / BSD-3-Clause / BSD-4-Clause / BSLA / Expat / GPL-2.0-only / GPL-2.0-or-later / GPL-3.0-only / GPL-3.0-or-later / ISC / LGPL / LGPL-2.0-only / LGPL-2.0-or-later / LGPL-2.1-only / LGPL-2.1-or-later / LGPL-3.0-only / LGPL-3.0-or-later / public-domain |
| libbsd0 | 0.12.2-2 | Debian 패키지 | BSD-2-Clause / BSD-2-clause-author / BSD-2-clause-verbatim / BSD-3-Clause / BSD-3-clause-John-Birrell / BSD-3-clause-Regents / BSD-3-clause-author / BSD-5-clause-Peter-Wemm / Beerware / Expat / ISC / ISC-Original / public-domain |
| libbz2-1.0 | 1.0.8-6 | Debian 패키지 | BSD-variant / GPL-2.0-only |
| libc-bin | 2.41-12+deb13u5 | Debian 패키지 | BSD-2-Clause / BSD-3-clause-Berkeley / BSD-3-clause-Carnegie / BSD-3-clause-Oracle / BSD-3-clause-WIDE / BSD-like-Spencer / BSL-1.0 / CORE-MATH / Carnegie / DEC / FSFAP / GPL-2.0-only / GPL-2.0-or-later / GPL-2+-with-link-exception / GPL-3.0-only / GPL-3.0-or-later / IBM / ISC / Inner-Net / LGPL-2.0-only / LGPL-2.0-or-later / LGPL-2.1-only / LGPL-2.1-or-later / LGPL-2.1+-with-link-exception / LGPL-3.0-only / LGPL-3.0-or-later / MIT-like-Lord / PCRE / SunPro / Unicode-DFS-2016 / Univ-Coimbra / public-domain |
| libc6 | 2.41-12+deb13u5 | Debian 패키지 | BSD-2-Clause / BSD-3-clause-Berkeley / BSD-3-clause-Carnegie / BSD-3-clause-Oracle / BSD-3-clause-WIDE / BSD-like-Spencer / BSL-1.0 / CORE-MATH / Carnegie / DEC / FSFAP / GPL-2.0-only / GPL-2.0-or-later / GPL-2+-with-link-exception / GPL-3.0-only / GPL-3.0-or-later / IBM / ISC / Inner-Net / LGPL-2.0-only / LGPL-2.0-or-later / LGPL-2.1-only / LGPL-2.1-or-later / LGPL-2.1+-with-link-exception / LGPL-3.0-only / LGPL-3.0-or-later / MIT-like-Lord / PCRE / SunPro / Unicode-DFS-2016 / Univ-Coimbra / public-domain |
| libcap-ng0 | 0.8.5-4+b1 | Debian 패키지 | GPL-2.0-only / GPL-2.0-or-later / GPL-3.0-only / LGPL-2.1-only / LGPL-2.1-or-later |
| libcap2 | 1:2.75-10+deb13u1+b3 | Debian 패키지 | BSD-3-Clause / GPL-2.0-only / GPL-2.0-or-later |
| libcrypt1 | 1:4.4.38-1 | Debian 패키지 | LGPL-2.1-or-later |
| libdb5.3t64 | 5.3.28+dfsg2-9 | Debian 패키지 | Artistic / BSD-3-Clause / BSD-3-clause-fjord / GPL / GPL-3.0-only / MIT-old / MS-PL / Sleepycat / TCL-like / X11 / Zlib |
| libdebconfclient0 | 0.280 | Debian 패키지 | BSD-2-Clause / GPL-2.0-only / GPL-2.0-or-later |
| libffi8 | 3.4.8-2 | Debian 패키지 | Expat / GPL / GPL-2.0-or-later / GPL-3.0-or-later / MPL-1.1 / X11 / public-domain |
| libgcc-s1 | 14.2.0-19 | Debian 패키지 | Artistic / GFDL-1.2-only / GPL / GPL-3.0-only / LGPL |
| libgdbm6t64 | 1.24-2 | Debian 패키지 | GFDL-NIV-1.3+ / GPL-2.0-only / GPL-2.0-or-later / GPL-3.0-only / GPL-3.0-or-later |
| libgmp10 | 2:6.3.0+dfsg-3 | Debian 패키지 | GPL-2.0-only / GPL-2.0-or-later / GPL-3.0-only / GPL-3.0-or-later / LGPL-3.0-only / LGPL-3.0-or-later |
| libhogweed6t64 | 3.10.1-1 | Debian 패키지 | Expat / GAP / GPL / GPL-2.0-only / GPL-2.0-or-later / GPL-3.0-or-later / LGPL / LGPL-2.0-only / LGPL-2.0-or-later / LGPL-3.0-or-later / public-domain |
| liblastlog2-2 | 2.41.5-0+deb13u1 | Debian 패키지 | BSD-2-Clause / BSD-3-Clause / BSD-4-Clause / BSLA / Expat / GPL-2.0-only / GPL-2.0-or-later / GPL-3.0-only / GPL-3.0-or-later / ISC / LGPL / LGPL-2.0-only / LGPL-2.0-or-later / LGPL-2.1-only / LGPL-2.1-or-later / LGPL-3.0-only / LGPL-3.0-or-later / public-domain |
| liblz4-1 | 1.10.0-4 | Debian 패키지 | BSD-2-Clause / GPL-2.0-only / GPL-2.0-or-later |
| liblzma5 | 5.8.1-1+deb13u2 | Debian 패키지 | 0BSD / FSFUL / FSFULLR / GPL-2.0-only / GPL-2.0-or-later / GPL-3.0-only / GPL-3.0-or-later-WITH-Autoconf-exception-macro / LGPL-2.1-only / LGPL-2.1-or-later / PD / PD-debian / noderivs / permissive-nowarranty |
| libmd0 | 1.1.0-2+b1 | Debian 패키지 | BSD-2-Clause / BSD-3-Clause / BSD-3-clause-Aaron-D-Gifford / Beerware / ISC / public-domain-md4 / public-domain-md5 / public-domain-sha1 |
| libmount1 | 2.41.5-0+deb13u1 | Debian 패키지 | BSD-2-Clause / BSD-3-Clause / BSD-4-Clause / BSLA / Expat / GPL-2.0-only / GPL-2.0-or-later / GPL-3.0-only / GPL-3.0-or-later / ISC / LGPL / LGPL-2.0-only / LGPL-2.0-or-later / LGPL-2.1-only / LGPL-2.1-or-later / LGPL-3.0-only / LGPL-3.0-or-later / public-domain |
| libncursesw6 | 6.5+20250216-2 | Debian 패키지 | BSD-3-Clause / MIT/X11 / X11 |
| libnettle8t64 | 3.10.1-1 | Debian 패키지 | Expat / GAP / GPL / GPL-2.0-only / GPL-2.0-or-later / GPL-3.0-or-later / LGPL / LGPL-2.0-only / LGPL-2.0-or-later / LGPL-3.0-or-later / public-domain |
| libpam-modules | 1.7.0-5 | Debian 패키지 | BSD-3-Clause / BSD-tcp_wrappers / Beerware / GPL-1.0-only / GPL-2.0-only / GPL-2.0-or-later / GPL-3.0-only / GPL-3.0-or-later / LGPL-2.0-only / LGPL-2.0-or-later / public-domain |
| libpam-modules-bin | 1.7.0-5 | Debian 패키지 | BSD-3-Clause / BSD-tcp_wrappers / Beerware / GPL-1.0-only / GPL-2.0-only / GPL-2.0-or-later / GPL-3.0-only / GPL-3.0-or-later / LGPL-2.0-only / LGPL-2.0-or-later / public-domain |
| libpam-runtime | 1.7.0-5 | Debian 패키지 | BSD-3-Clause / BSD-tcp_wrappers / Beerware / GPL-1.0-only / GPL-2.0-only / GPL-2.0-or-later / GPL-3.0-only / GPL-3.0-or-later / LGPL-2.0-only / LGPL-2.0-or-later / public-domain |
| libpam0g | 1.7.0-5 | Debian 패키지 | BSD-3-Clause / BSD-tcp_wrappers / Beerware / GPL-1.0-only / GPL-2.0-only / GPL-2.0-or-later / GPL-3.0-only / GPL-3.0-or-later / LGPL-2.0-only / LGPL-2.0-or-later / public-domain |
| libpcre2-8-0 | 10.46-1~deb13u3 | Debian 패키지 | BSD-2-Clause / BSD-3-Clause / BSD-3-clause-Cambridge / X11 / public-domain |
| libreadline8t64 | 8.2-6 | Debian 패키지 | GFDL / GFDL-NIV-1.3+ / GPL-2.0-only / GPL-2.0-or-later / GPL-3.0-only / GPL-3.0-or-later / ISC-no-attribution |
| libseccomp2 | 2.6.0-2 | Debian 패키지 | LGPL-2.1-only |
| libselinux1 | 3.8.1-1 | Debian 패키지 | GPL-2.0-only / public-domain |
| libsemanage-common | 3.8.1-1 | Debian 패키지 | GPL-2.0-only / LGPL-2.1-only / LGPL-2.1-or-later |
| libsemanage2 | 3.8.1-1 | Debian 패키지 | GPL-2.0-only / LGPL-2.1-only / LGPL-2.1-or-later |
| libsepol2 | 3.8.1-1 | Debian 패키지 | GPL-2.0-only / GPL-2.0-or-later / LGPL-2.1-only / LGPL-2.1-or-later / Zlib |
| libsmartcols1 | 2.41.5-0+deb13u1 | Debian 패키지 | BSD-2-Clause / BSD-3-Clause / BSD-4-Clause / BSLA / Expat / GPL-2.0-only / GPL-2.0-or-later / GPL-3.0-only / GPL-3.0-or-later / ISC / LGPL / LGPL-2.0-only / LGPL-2.0-or-later / LGPL-2.1-only / LGPL-2.1-or-later / LGPL-3.0-only / LGPL-3.0-or-later / public-domain |
| libsqlite3-0 | 3.46.1-7+deb13u2 | Debian 패키지 | GPL-2.0-only / GPL-2.0-or-later / public-domain |
| libssl3t64 | 3.5.9-1~deb13u1 | Debian 패키지 | Apache-2.0 / Artistic / GPL-1.0-only / GPL-1.0-or-later |
| libstdc++6 | 14.2.0-19 | Debian 패키지 | Artistic / GFDL-1.2-only / GPL / GPL-3.0-only / LGPL |
| libsystemd0 | 257.13-1~deb13u1 | Debian 패키지 | CC0-1.0 / Expat / GPL-2.0-only / GPL-2.0-or-later / LGPL-2.1-only / LGPL-2.1-or-later / public-domain |
| libtinfo6 | 6.5+20250216-2 | Debian 패키지 | BSD-3-Clause / MIT/X11 / X11 |
| libudev1 | 257.13-1~deb13u1 | Debian 패키지 | CC0-1.0 / Expat / GPL-2.0-only / GPL-2.0-or-later / LGPL-2.1-only / LGPL-2.1-or-later / public-domain |
| libuuid1 | 2.41.5-0+deb13u1 | Debian 패키지 | BSD-2-Clause / BSD-3-Clause / BSD-4-Clause / BSLA / Expat / GPL-2.0-only / GPL-2.0-or-later / GPL-3.0-only / GPL-3.0-or-later / ISC / LGPL / LGPL-2.0-only / LGPL-2.0-or-later / LGPL-2.1-only / LGPL-2.1-or-later / LGPL-3.0-only / LGPL-3.0-or-later / public-domain |
| libxxhash0 | 0.8.3-2 | Debian 패키지 | BSD-2-Clause / GPL-2.0-only / GPL-2.0-or-later |
| libzstd1 | 1.5.7+dfsg-1 | Debian 패키지 | BSD-3-Clause / Expat / GPL-2.0-only / Zlib |
| login | 1:4.16.0-2+really2.41.5-0+deb13u1 | Debian 패키지 | BSD-2-Clause / BSD-3-Clause / BSD-4-Clause / BSLA / Expat / GPL-2.0-only / GPL-2.0-or-later / GPL-3.0-only / GPL-3.0-or-later / ISC / LGPL / LGPL-2.0-only / LGPL-2.0-or-later / LGPL-2.1-only / LGPL-2.1-or-later / LGPL-3.0-only / LGPL-3.0-or-later / public-domain |
| login.defs | 1:4.17.4-2 | Debian 패키지 | BSD-3-Clause / GPL-1.0-only / GPL-2.0-only / GPL-2.0-or-later |
| mawk | 1.3.4.20250131-1 | Debian 패키지 | CC-BY-3.0 / GPL-2.0-only / X11 |
| mount | 2.41.5-0+deb13u1 | Debian 패키지 | BSD-2-Clause / BSD-3-Clause / BSD-4-Clause / BSLA / Expat / GPL-2.0-only / GPL-2.0-or-later / GPL-3.0-only / GPL-3.0-or-later / ISC / LGPL / LGPL-2.0-only / LGPL-2.0-or-later / LGPL-2.1-only / LGPL-2.1-or-later / LGPL-3.0-only / LGPL-3.0-or-later / public-domain |
| ncurses-base | 6.5+20250216-2 | Debian 패키지 | BSD-3-Clause / MIT/X11 / X11 |
| ncurses-bin | 6.5+20250216-2 | Debian 패키지 | BSD-3-Clause / MIT/X11 / X11 |
| netbase | 6.5 | Debian 패키지 | GPL-2.0-only |
| openssl | 3.5.9-1~deb13u1 | Debian 패키지 | Apache-2.0 / Artistic / GPL-1.0-only / GPL-1.0-or-later |
| openssl-provider-legacy | 3.5.9-1~deb13u1 | Debian 패키지 | Apache-2.0 / Artistic / GPL-1.0-only / GPL-1.0-or-later |
| passwd | 1:4.17.4-2 | Debian 패키지 | BSD-3-Clause / GPL-1.0-only / GPL-2.0-only / GPL-2.0-or-later |
| perl-base | 5.40.1-6+deb13u1 | Debian 패키지 | Artistic / Artistic-2.0 / Artistic-dist / BSD-3-Clause / BSD-3-clause-GENERIC / BSD-3-clause-with-weird-numbering / BSD-4-clause-POWERDOG / BZIP / DONT-CHANGE-THE-GPL / Expat / FSFAP / GPL-1.0-only / GPL-1.0-or-later / GPL-2.0-only / GPL-2.0-or-later / GPL-3+-WITH-BISON-EXCEPTION / LGPL-2.1-only / REGCOMP / REGCOMP, / SDBM-PUBLIC-DOMAIN / TEXT-TABS / Unicode / Zlib |
| readline-common | 8.2-6 | Debian 패키지 | GFDL / GFDL-NIV-1.3+ / GPL-2.0-only / GPL-2.0-or-later / GPL-3.0-only / GPL-3.0-or-later / ISC-no-attribution |
| sed | 4.9-2+deb13u1 | Debian 패키지 | BSD-4-Clause-UC / BSL-1.0 / GFDL-1.3-only / GFDL-NIV-1.3+ / GPL-3.0-only / GPL-3.0-or-later / ISC / X11 / pcre |
| sqv | 1.3.0-3+b2 | Debian 패키지 | LGPL-2.0-only / LGPL-2.0-or-later |
| sysvinit-utils | 3.14-4 | Debian 패키지 | GPL-2.0-only / GPL-2.0-or-later / GPL-3.0-only / LGPL-2.1-only / LGPL-2.1-or-later |
| tar | 1.35+dfsg-3.1 | Debian 패키지 | GPL-2.0-only / GPL-2.0-or-later / GPL-3.0-only / GPL-3.0-or-later / LGPL-2.1-only / LGPL-2.1-or-later / LGPL-3.0-only / LGPL-3.0-or-later |
| tzdata | 2026f-0+deb13u1 | Debian 패키지 | public-domain |
| util-linux | 2.41.5-0+deb13u1 | Debian 패키지 | BSD-2-Clause / BSD-3-Clause / BSD-4-Clause / BSLA / Expat / GPL-2.0-only / GPL-2.0-or-later / GPL-3.0-only / GPL-3.0-or-later / ISC / LGPL / LGPL-2.0-only / LGPL-2.0-or-later / LGPL-2.1-only / LGPL-2.1-or-later / LGPL-3.0-only / LGPL-3.0-or-later / public-domain |
| zlib1g | 1:1.3.dfsg+really1.3.1-1+deb13u1 | Debian 패키지 | Zlib |
| annotated-types | 0.8.0 | Python | MIT |
| anyio | 4.15.1 | Python | MIT |
| arrow | 1.4.0 | Python | Apache-2.0 |
| attrs | 26.1.0 | Python | MIT |
| certifi | 2026.10.23 | Python | MPL-2.0 |
| cffi | 2.1.1 | Python | MIT-0 |
| cryptography | 50.0.2 | Python | Apache-2.0 OR BSD-3-Clause |
| fqdn | 1.6.0 | Python | MPL-2.0 |
| h11 | 0.16.0 | Python | MIT |
| httpcore | 1.0.9 | Python | BSD-3-Clause |
| httpx | 0.28.1 | Python | BSD-3-Clause |
| idna | 3.20 | Python | BSD-3-Clause |
| isoduration | 20.11.0 | Python | UNKNOWN |
| jsonpointer | 3.6 | Python | Modified BSD License |
| jsonschema | 4.26.0 | Python | MIT |
| jsonschema-path | 0.5.0 | Python | Apache-2.0 |
| jsonschema-specifications | 2025.9.1 | Python | MIT |
| lazy-object-proxy | 1.13.0 | Python | BSD-2-Clause |
| openapi-schema-validator | 0.9.0 | Python | BSD-3-Clause |
| openapi-spec-validator | 0.9.0 | Python | Apache-2.0 |
| pathable | 0.6.0 | Python | Apache-2.0 |
| pip | 25.0.1 | Python | MIT |
| psycopg | 3.3.6 | Python | LGPL-3.0-only |
| psycopg-binary | 3.3.6 | Python | LGPL-3.0-only |
| pycparser | 3.12 | Python | BSD-3-Clause |
| pydantic | 2.14.1 | Python | MIT |
| pydantic-core | 2.50.1 | Python | MIT |
| pydantic-settings | 2.16.2 | Python | MIT |
| python-dateutil | 2.9.0.post0 | Python | Dual License |
| python-dotenv | 1.2.4 | Python | BSD-3-Clause |
| pyyaml | 6.0.3 | Python | MIT |
| referencing | 0.37.0 | Python | MIT |
| rfc3339-validator | 0.1.4 | Python | MIT license |
| rfc3987 | 1.3.8 | Python | GNU GPLv3+ |
| rpds-py | 2026.9.1 | Python | MIT |
| six | 1.17.0 | Python | MIT |
| tree-sitter | 0.25.2 | Python | MIT |
| tree-sitter-java | 0.23.5 | Python | MIT |
| typing-extensions | 4.16.0 | Python | PSF-2.0 |
| typing-inspection | 0.4.4 | Python | MIT |
| tzdata | 2026.5 | Python | Apache-2.0 |
| uri-template | 1.3.0 | Python | MIT License |
| webcolors | 25.10.0 | Python | BSD-3-Clause |

## SADE 로그 분석 워커 (sade-analysis-worker)

구성요소 114개

| 이름 | 버전 | 종류 | 라이선스 |
|---|---|---|---|
| python | 3.12.16 | 실행 파일 | PSF-2.0 |
| adduser | 3.152 | Debian 패키지 | GPL-2.0-only / GPL-2.0-or-later |
| apt | 3.0.4 | Debian 패키지 | BSD-3-Clause / Expat / GPL-2.0-only / GPL-2.0-or-later / curl |
| base-files | 13.8+deb13u8 | Debian 패키지 | GPL-2.0-only / GPL-2.0-or-later / verbatim |
| base-passwd | 3.6.7 | Debian 패키지 | GPL-2.0-only / public-domain |
| bash | 5.2.37-2+b10 | Debian 패키지 | BSD-4-Clause-UC / GFDL-1.3-only / GFDL-NIV-1.3 / GPL-2.0-only / GPL-2.0-or-later / GPL-3.0-only / GPL-3.0-or-later / Latex2e / MIT-like / permissive |
| bsdutils | 1:2.41.5-0+deb13u1 | Debian 패키지 | BSD-2-Clause / BSD-3-Clause / BSD-4-Clause / BSLA / Expat / GPL-2.0-only / GPL-2.0-or-later / GPL-3.0-only / GPL-3.0-or-later / ISC / LGPL / LGPL-2.0-only / LGPL-2.0-or-later / LGPL-2.1-only / LGPL-2.1-or-later / LGPL-3.0-only / LGPL-3.0-or-later / public-domain |
| ca-certificates | 20250419+deb13u1 | Debian 패키지 | GPL-2.0-only / GPL-2.0-or-later / MPL-2.0 |
| coreutils | 9.7-3 | Debian 패키지 | BSD-4-Clause-UC / FSFULLR / GFDL-1.3-only / GFDL-NIV-1.3 / GPL-3.0-only / GPL-3.0-or-later / ISC |
| dash | 0.5.12-12 | Debian 패키지 | BSD-3-Clause / GPL-2.0-only / GPL-2.0-or-later / public-domain |
| debconf | 1.5.91 | Debian 패키지 | BSD-2-Clause |
| debian-archive-keyring | 2025.1 | Debian 패키지 | GPL |
| debianutils | 5.23.2 | Debian 패키지 | GPL-2.0-only / GPL-2.0-or-later / SMAIL-GPL / public-domain |
| diffutils | 1:3.10-4 | Debian 패키지 | FSFAP / FSFULLR / GFDL-1.3-only / GFDL-NIV-1.3 / GPL-2.0-only / GPL-2.0-or-later / GPL-3.0-only / GPL-3.0-or-later / LGPL-2.0-only / LGPL-2.0-or-later / LGPL-2.1-only / LGPL-2.1-or-later / LGPL-3.0-only / LGPL-3.0-or-later / X11 / public-domain |
| dpkg | 1.22.22 | Debian 패키지 | GPL-2.0-only / GPL-2.0-or-later / public-domain-s-s-d |
| findutils | 4.10.0-3 | Debian 패키지 | BSD-3-Clause / FSFAP / FSFULLR / GFDL-1.3-only / GFDL-NIV-1.3+ / GPL / GPL-2.0-only / GPL-2.0-or-later / GPL-3.0-only / GPL-3.0-or-later / ISC / LGPL / LGPL-2.0-only / LGPL-2.0-or-later / LGPL-2.1-only / LGPL-2.1-or-later / LGPL-3.0-only / LGPL-3.0-or-later / X11 / public-domain |
| gcc-14-base | 14.2.0-19 | Debian 패키지 | Artistic / GFDL-1.2-only / GPL / GPL-3.0-only / LGPL |
| grep | 3.11-4 | Debian 패키지 | GPL-3.0-only / GPL-3.0-or-later |
| gzip | 1.13-1+deb13u1 | Debian 패키지 | FSF-manpages / GFDL-1.3+-no-invariant / GFDL-3 / GPL-3.0-only / GPL-3.0-or-later |
| hostname | 3.25 | Debian 패키지 | GPL-2.0-only |
| init-system-helpers | 1.69~deb13u1 | Debian 패키지 | BSD-3-Clause / GPL-2.0-only / GPL-2.0-or-later |
| libacl1 | 2.3.2-2+b1 | Debian 패키지 | GPL-2.0-only / GPL-2.0-or-later / LGPL-2.0-or-later / LGPL-2.1-only |
| libapt-pkg7.0 | 3.0.4 | Debian 패키지 | BSD-3-Clause / Expat / GPL-2.0-only / GPL-2.0-or-later / curl |
| libattr1 | 1:2.5.2-3 | Debian 패키지 | GPL-2.0-only / GPL-2.0-or-later / LGPL-2.0-or-later / LGPL-2.1-only |
| libaudit-common | 1:4.0.2-2+deb13u1 | Debian 패키지 | GPL-1.0-only / GPL-2.0-only / LGPL-2.1-only |
| libaudit1 | 1:4.0.2-2+deb13u1 | Debian 패키지 | GPL-1.0-only / GPL-2.0-only / LGPL-2.1-only |
| libblkid1 | 2.41.5-0+deb13u1 | Debian 패키지 | BSD-2-Clause / BSD-3-Clause / BSD-4-Clause / BSLA / Expat / GPL-2.0-only / GPL-2.0-or-later / GPL-3.0-only / GPL-3.0-or-later / ISC / LGPL / LGPL-2.0-only / LGPL-2.0-or-later / LGPL-2.1-only / LGPL-2.1-or-later / LGPL-3.0-only / LGPL-3.0-or-later / public-domain |
| libbsd0 | 0.12.2-2 | Debian 패키지 | BSD-2-Clause / BSD-2-clause-author / BSD-2-clause-verbatim / BSD-3-Clause / BSD-3-clause-John-Birrell / BSD-3-clause-Regents / BSD-3-clause-author / BSD-5-clause-Peter-Wemm / Beerware / Expat / ISC / ISC-Original / public-domain |
| libbz2-1.0 | 1.0.8-6 | Debian 패키지 | BSD-variant / GPL-2.0-only |
| libc-bin | 2.41-12+deb13u5 | Debian 패키지 | BSD-2-Clause / BSD-3-clause-Berkeley / BSD-3-clause-Carnegie / BSD-3-clause-Oracle / BSD-3-clause-WIDE / BSD-like-Spencer / BSL-1.0 / CORE-MATH / Carnegie / DEC / FSFAP / GPL-2.0-only / GPL-2.0-or-later / GPL-2+-with-link-exception / GPL-3.0-only / GPL-3.0-or-later / IBM / ISC / Inner-Net / LGPL-2.0-only / LGPL-2.0-or-later / LGPL-2.1-only / LGPL-2.1-or-later / LGPL-2.1+-with-link-exception / LGPL-3.0-only / LGPL-3.0-or-later / MIT-like-Lord / PCRE / SunPro / Unicode-DFS-2016 / Univ-Coimbra / public-domain |
| libc6 | 2.41-12+deb13u5 | Debian 패키지 | BSD-2-Clause / BSD-3-clause-Berkeley / BSD-3-clause-Carnegie / BSD-3-clause-Oracle / BSD-3-clause-WIDE / BSD-like-Spencer / BSL-1.0 / CORE-MATH / Carnegie / DEC / FSFAP / GPL-2.0-only / GPL-2.0-or-later / GPL-2+-with-link-exception / GPL-3.0-only / GPL-3.0-or-later / IBM / ISC / Inner-Net / LGPL-2.0-only / LGPL-2.0-or-later / LGPL-2.1-only / LGPL-2.1-or-later / LGPL-2.1+-with-link-exception / LGPL-3.0-only / LGPL-3.0-or-later / MIT-like-Lord / PCRE / SunPro / Unicode-DFS-2016 / Univ-Coimbra / public-domain |
| libcap-ng0 | 0.8.5-4+b1 | Debian 패키지 | GPL-2.0-only / GPL-2.0-or-later / GPL-3.0-only / LGPL-2.1-only / LGPL-2.1-or-later |
| libcap2 | 1:2.75-10+deb13u1+b3 | Debian 패키지 | BSD-3-Clause / GPL-2.0-only / GPL-2.0-or-later |
| libcrypt1 | 1:4.4.38-1 | Debian 패키지 | LGPL-2.1-or-later |
| libdb5.3t64 | 5.3.28+dfsg2-9 | Debian 패키지 | Artistic / BSD-3-Clause / BSD-3-clause-fjord / GPL / GPL-3.0-only / MIT-old / MS-PL / Sleepycat / TCL-like / X11 / Zlib |
| libdebconfclient0 | 0.280 | Debian 패키지 | BSD-2-Clause / GPL-2.0-only / GPL-2.0-or-later |
| libffi8 | 3.4.8-2 | Debian 패키지 | Expat / GPL / GPL-2.0-or-later / GPL-3.0-or-later / MPL-1.1 / X11 / public-domain |
| libgcc-s1 | 14.2.0-19 | Debian 패키지 | Artistic / GFDL-1.2-only / GPL / GPL-3.0-only / LGPL |
| libgdbm6t64 | 1.24-2 | Debian 패키지 | GFDL-NIV-1.3+ / GPL-2.0-only / GPL-2.0-or-later / GPL-3.0-only / GPL-3.0-or-later |
| libgmp10 | 2:6.3.0+dfsg-3 | Debian 패키지 | GPL-2.0-only / GPL-2.0-or-later / GPL-3.0-only / GPL-3.0-or-later / LGPL-3.0-only / LGPL-3.0-or-later |
| libhogweed6t64 | 3.10.1-1 | Debian 패키지 | Expat / GAP / GPL / GPL-2.0-only / GPL-2.0-or-later / GPL-3.0-or-later / LGPL / LGPL-2.0-only / LGPL-2.0-or-later / LGPL-3.0-or-later / public-domain |
| liblastlog2-2 | 2.41.5-0+deb13u1 | Debian 패키지 | BSD-2-Clause / BSD-3-Clause / BSD-4-Clause / BSLA / Expat / GPL-2.0-only / GPL-2.0-or-later / GPL-3.0-only / GPL-3.0-or-later / ISC / LGPL / LGPL-2.0-only / LGPL-2.0-or-later / LGPL-2.1-only / LGPL-2.1-or-later / LGPL-3.0-only / LGPL-3.0-or-later / public-domain |
| liblz4-1 | 1.10.0-4 | Debian 패키지 | BSD-2-Clause / GPL-2.0-only / GPL-2.0-or-later |
| liblzma5 | 5.8.1-1+deb13u2 | Debian 패키지 | 0BSD / FSFUL / FSFULLR / GPL-2.0-only / GPL-2.0-or-later / GPL-3.0-only / GPL-3.0-or-later-WITH-Autoconf-exception-macro / LGPL-2.1-only / LGPL-2.1-or-later / PD / PD-debian / noderivs / permissive-nowarranty |
| libmd0 | 1.1.0-2+b1 | Debian 패키지 | BSD-2-Clause / BSD-3-Clause / BSD-3-clause-Aaron-D-Gifford / Beerware / ISC / public-domain-md4 / public-domain-md5 / public-domain-sha1 |
| libmount1 | 2.41.5-0+deb13u1 | Debian 패키지 | BSD-2-Clause / BSD-3-Clause / BSD-4-Clause / BSLA / Expat / GPL-2.0-only / GPL-2.0-or-later / GPL-3.0-only / GPL-3.0-or-later / ISC / LGPL / LGPL-2.0-only / LGPL-2.0-or-later / LGPL-2.1-only / LGPL-2.1-or-later / LGPL-3.0-only / LGPL-3.0-or-later / public-domain |
| libncursesw6 | 6.5+20250216-2 | Debian 패키지 | BSD-3-Clause / MIT/X11 / X11 |
| libnettle8t64 | 3.10.1-1 | Debian 패키지 | Expat / GAP / GPL / GPL-2.0-only / GPL-2.0-or-later / GPL-3.0-or-later / LGPL / LGPL-2.0-only / LGPL-2.0-or-later / LGPL-3.0-or-later / public-domain |
| libpam-modules | 1.7.0-5 | Debian 패키지 | BSD-3-Clause / BSD-tcp_wrappers / Beerware / GPL-1.0-only / GPL-2.0-only / GPL-2.0-or-later / GPL-3.0-only / GPL-3.0-or-later / LGPL-2.0-only / LGPL-2.0-or-later / public-domain |
| libpam-modules-bin | 1.7.0-5 | Debian 패키지 | BSD-3-Clause / BSD-tcp_wrappers / Beerware / GPL-1.0-only / GPL-2.0-only / GPL-2.0-or-later / GPL-3.0-only / GPL-3.0-or-later / LGPL-2.0-only / LGPL-2.0-or-later / public-domain |
| libpam-runtime | 1.7.0-5 | Debian 패키지 | BSD-3-Clause / BSD-tcp_wrappers / Beerware / GPL-1.0-only / GPL-2.0-only / GPL-2.0-or-later / GPL-3.0-only / GPL-3.0-or-later / LGPL-2.0-only / LGPL-2.0-or-later / public-domain |
| libpam0g | 1.7.0-5 | Debian 패키지 | BSD-3-Clause / BSD-tcp_wrappers / Beerware / GPL-1.0-only / GPL-2.0-only / GPL-2.0-or-later / GPL-3.0-only / GPL-3.0-or-later / LGPL-2.0-only / LGPL-2.0-or-later / public-domain |
| libpcre2-8-0 | 10.46-1~deb13u3 | Debian 패키지 | BSD-2-Clause / BSD-3-Clause / BSD-3-clause-Cambridge / X11 / public-domain |
| libreadline8t64 | 8.2-6 | Debian 패키지 | GFDL / GFDL-NIV-1.3+ / GPL-2.0-only / GPL-2.0-or-later / GPL-3.0-only / GPL-3.0-or-later / ISC-no-attribution |
| libseccomp2 | 2.6.0-2 | Debian 패키지 | LGPL-2.1-only |
| libselinux1 | 3.8.1-1 | Debian 패키지 | GPL-2.0-only / public-domain |
| libsemanage-common | 3.8.1-1 | Debian 패키지 | GPL-2.0-only / LGPL-2.1-only / LGPL-2.1-or-later |
| libsemanage2 | 3.8.1-1 | Debian 패키지 | GPL-2.0-only / LGPL-2.1-only / LGPL-2.1-or-later |
| libsepol2 | 3.8.1-1 | Debian 패키지 | GPL-2.0-only / GPL-2.0-or-later / LGPL-2.1-only / LGPL-2.1-or-later / Zlib |
| libsmartcols1 | 2.41.5-0+deb13u1 | Debian 패키지 | BSD-2-Clause / BSD-3-Clause / BSD-4-Clause / BSLA / Expat / GPL-2.0-only / GPL-2.0-or-later / GPL-3.0-only / GPL-3.0-or-later / ISC / LGPL / LGPL-2.0-only / LGPL-2.0-or-later / LGPL-2.1-only / LGPL-2.1-or-later / LGPL-3.0-only / LGPL-3.0-or-later / public-domain |
| libsqlite3-0 | 3.46.1-7+deb13u2 | Debian 패키지 | GPL-2.0-only / GPL-2.0-or-later / public-domain |
| libssl3t64 | 3.5.9-1~deb13u1 | Debian 패키지 | Apache-2.0 / Artistic / GPL-1.0-only / GPL-1.0-or-later |
| libstdc++6 | 14.2.0-19 | Debian 패키지 | Artistic / GFDL-1.2-only / GPL / GPL-3.0-only / LGPL |
| libsystemd0 | 257.13-1~deb13u1 | Debian 패키지 | CC0-1.0 / Expat / GPL-2.0-only / GPL-2.0-or-later / LGPL-2.1-only / LGPL-2.1-or-later / public-domain |
| libtinfo6 | 6.5+20250216-2 | Debian 패키지 | BSD-3-Clause / MIT/X11 / X11 |
| libudev1 | 257.13-1~deb13u1 | Debian 패키지 | CC0-1.0 / Expat / GPL-2.0-only / GPL-2.0-or-later / LGPL-2.1-only / LGPL-2.1-or-later / public-domain |
| libuuid1 | 2.41.5-0+deb13u1 | Debian 패키지 | BSD-2-Clause / BSD-3-Clause / BSD-4-Clause / BSLA / Expat / GPL-2.0-only / GPL-2.0-or-later / GPL-3.0-only / GPL-3.0-or-later / ISC / LGPL / LGPL-2.0-only / LGPL-2.0-or-later / LGPL-2.1-only / LGPL-2.1-or-later / LGPL-3.0-only / LGPL-3.0-or-later / public-domain |
| libxxhash0 | 0.8.3-2 | Debian 패키지 | BSD-2-Clause / GPL-2.0-only / GPL-2.0-or-later |
| libzstd1 | 1.5.7+dfsg-1 | Debian 패키지 | BSD-3-Clause / Expat / GPL-2.0-only / Zlib |
| login | 1:4.16.0-2+really2.41.5-0+deb13u1 | Debian 패키지 | BSD-2-Clause / BSD-3-Clause / BSD-4-Clause / BSLA / Expat / GPL-2.0-only / GPL-2.0-or-later / GPL-3.0-only / GPL-3.0-or-later / ISC / LGPL / LGPL-2.0-only / LGPL-2.0-or-later / LGPL-2.1-only / LGPL-2.1-or-later / LGPL-3.0-only / LGPL-3.0-or-later / public-domain |
| login.defs | 1:4.17.4-2 | Debian 패키지 | BSD-3-Clause / GPL-1.0-only / GPL-2.0-only / GPL-2.0-or-later |
| mawk | 1.3.4.20250131-1 | Debian 패키지 | CC-BY-3.0 / GPL-2.0-only / X11 |
| mount | 2.41.5-0+deb13u1 | Debian 패키지 | BSD-2-Clause / BSD-3-Clause / BSD-4-Clause / BSLA / Expat / GPL-2.0-only / GPL-2.0-or-later / GPL-3.0-only / GPL-3.0-or-later / ISC / LGPL / LGPL-2.0-only / LGPL-2.0-or-later / LGPL-2.1-only / LGPL-2.1-or-later / LGPL-3.0-only / LGPL-3.0-or-later / public-domain |
| ncurses-base | 6.5+20250216-2 | Debian 패키지 | BSD-3-Clause / MIT/X11 / X11 |
| ncurses-bin | 6.5+20250216-2 | Debian 패키지 | BSD-3-Clause / MIT/X11 / X11 |
| netbase | 6.5 | Debian 패키지 | GPL-2.0-only |
| openssl | 3.5.9-1~deb13u1 | Debian 패키지 | Apache-2.0 / Artistic / GPL-1.0-only / GPL-1.0-or-later |
| openssl-provider-legacy | 3.5.9-1~deb13u1 | Debian 패키지 | Apache-2.0 / Artistic / GPL-1.0-only / GPL-1.0-or-later |
| passwd | 1:4.17.4-2 | Debian 패키지 | BSD-3-Clause / GPL-1.0-only / GPL-2.0-only / GPL-2.0-or-later |
| perl-base | 5.40.1-6+deb13u1 | Debian 패키지 | Artistic / Artistic-2.0 / Artistic-dist / BSD-3-Clause / BSD-3-clause-GENERIC / BSD-3-clause-with-weird-numbering / BSD-4-clause-POWERDOG / BZIP / DONT-CHANGE-THE-GPL / Expat / FSFAP / GPL-1.0-only / GPL-1.0-or-later / GPL-2.0-only / GPL-2.0-or-later / GPL-3+-WITH-BISON-EXCEPTION / LGPL-2.1-only / REGCOMP / REGCOMP, / SDBM-PUBLIC-DOMAIN / TEXT-TABS / Unicode / Zlib |
| readline-common | 8.2-6 | Debian 패키지 | GFDL / GFDL-NIV-1.3+ / GPL-2.0-only / GPL-2.0-or-later / GPL-3.0-only / GPL-3.0-or-later / ISC-no-attribution |
| sed | 4.9-2+deb13u1 | Debian 패키지 | BSD-4-Clause-UC / BSL-1.0 / GFDL-1.3-only / GFDL-NIV-1.3+ / GPL-3.0-only / GPL-3.0-or-later / ISC / X11 / pcre |
| sqv | 1.3.0-3+b2 | Debian 패키지 | LGPL-2.0-only / LGPL-2.0-or-later |
| sysvinit-utils | 3.14-4 | Debian 패키지 | GPL-2.0-only / GPL-2.0-or-later / GPL-3.0-only / LGPL-2.1-only / LGPL-2.1-or-later |
| tar | 1.35+dfsg-3.1 | Debian 패키지 | GPL-2.0-only / GPL-2.0-or-later / GPL-3.0-only / GPL-3.0-or-later / LGPL-2.1-only / LGPL-2.1-or-later / LGPL-3.0-only / LGPL-3.0-or-later |
| tzdata | 2026f-0+deb13u1 | Debian 패키지 | public-domain |
| util-linux | 2.41.5-0+deb13u1 | Debian 패키지 | BSD-2-Clause / BSD-3-Clause / BSD-4-Clause / BSLA / Expat / GPL-2.0-only / GPL-2.0-or-later / GPL-3.0-only / GPL-3.0-or-later / ISC / LGPL / LGPL-2.0-only / LGPL-2.0-or-later / LGPL-2.1-only / LGPL-2.1-or-later / LGPL-3.0-only / LGPL-3.0-or-later / public-domain |
| zlib1g | 1:1.3.dfsg+really1.3.1-1+deb13u1 | Debian 패키지 | Zlib |
| annotated-types | 0.8.0 | Python | MIT |
| attrs | 26.1.0 | Python | MIT |
| cffi | 2.1.1 | Python | MIT-0 |
| cryptography | 50.0.2 | Python | Apache-2.0 OR BSD-3-Clause |
| jsonschema | 4.26.0 | Python | MIT |
| jsonschema-path | 0.5.0 | Python | Apache-2.0 |
| jsonschema-specifications | 2025.9.1 | Python | MIT |
| lazy-object-proxy | 1.13.0 | Python | BSD-2-Clause |
| openapi-schema-validator | 0.9.0 | Python | BSD-3-Clause |
| openapi-spec-validator | 0.9.0 | Python | Apache-2.0 |
| pathable | 0.6.0 | Python | Apache-2.0 |
| pip | 25.0.1 | Python | MIT |
| psycopg | 3.3.6 | Python | LGPL-3.0-only |
| psycopg-binary | 3.3.6 | Python | LGPL-3.0-only |
| pycparser | 3.12 | Python | BSD-3-Clause |
| pydantic | 2.14.1 | Python | MIT |
| pydantic-core | 2.50.1 | Python | MIT |
| pydantic-settings | 2.16.2 | Python | MIT |
| python-dotenv | 1.2.4 | Python | BSD-3-Clause |
| pyyaml | 6.0.3 | Python | MIT |
| referencing | 0.37.0 | Python | MIT |
| rfc3339-validator | 0.1.4 | Python | MIT license |
| rpds-py | 2026.9.1 | Python | MIT |
| six | 1.17.0 | Python | MIT |
| typing-extensions | 4.16.0 | Python | PSF-2.0 |
| typing-inspection | 0.4.4 | Python | MIT |

## PostgreSQL 16 (postgres:16-alpine)

구성요소 49개

| 이름 | 버전 | 종류 | 라이선스 |
|---|---|---|---|
| alpine-baselayout | 3.7.2-r1 | Alpine 패키지 | GPL-2.0-only |
| alpine-baselayout-data | 3.7.2-r1 | Alpine 패키지 | GPL-2.0-only |
| alpine-keys | 2.6-r0 | Alpine 패키지 | MIT |
| alpine-release | 3.24.4-r0 | Alpine 패키지 | MIT |
| apk-tools | 3.0.9-r0 | Alpine 패키지 | GPL-2.0-only |
| bash | 5.3.9-r1 | Alpine 패키지 | GPL-3.0-or-later |
| busybox | 1.37.0-r31 | Alpine 패키지 | GPL-2.0-only |
| busybox-binsh | 1.37.0-r31 | Alpine 패키지 | GPL-2.0-only |
| ca-certificates-bundle | 20261020-r0 | Alpine 패키지 | MPL-2.0 AND MIT |
| gdbm | 1.26-r0 | Alpine 패키지 | GPL-3.0-or-later |
| icu-data-full | 78.1-r0 | Alpine 패키지 | ICU |
| icu-libs | 78.1-r0 | Alpine 패키지 | ICU |
| keyutils-libs | 1.6.3-r4 | Alpine 패키지 | GPL-2.0-or-later AND LGPL-2.0-or-later |
| krb5-conf | 1.0-r2 | Alpine 패키지 | MIT |
| krb5-libs | 1.22.3-r0 | Alpine 패키지 | MIT |
| libapk | 3.0.9-r0 | Alpine 패키지 | GPL-2.0-only |
| libcom_err | 1.47.4-r0 | Alpine 패키지 | GPL-2.0-or-later AND LGPL-2.0-or-later AND BSD-3-Clause AND MIT |
| libcrypto3 | 3.5.9-r0 | Alpine 패키지 | Apache-2.0 |
| libedit | 20260508.3.1-r1 | Alpine 패키지 | BSD-3-Clause |
| libffi | 3.5.2-r1 | Alpine 패키지 | MIT |
| libgcc | 15.2.0-r5 | Alpine 패키지 | GPL-2.0-or-later AND LGPL-2.1-or-later |
| libldap | 2.6.15-r0 | Alpine 패키지 | OLDAP-2.8 |
| libncursesw | 6.6_p20260516-r0 | Alpine 패키지 | X11 |
| libsasl | 2.1.28-r9 | Alpine 패키지 | BSD-3-Clause-Attribution AND BSD-4-Clause |
| libssl3 | 3.5.9-r0 | Alpine 패키지 | Apache-2.0 |
| libstdc++ | 15.2.0-r5 | Alpine 패키지 | GPL-2.0-or-later AND LGPL-2.1-or-later |
| libuuid | 2.42.3-r1 | Alpine 패키지 | BSD-3-Clause |
| libverto | 0.3.2-r2 | Alpine 패키지 | MIT |
| libxml2 | 2.13.9-r2 | Alpine 패키지 | MIT |
| libxslt | 1.1.43-r4 | Alpine 패키지 | X11 |
| llvm21-libs | 21.1.8-r1 | Alpine 패키지 | Apache-2.0 |
| lz4-libs | 1.10.0-r1 | Alpine 패키지 | BSD-2-Clause AND GPL-2.0-or-later |
| musl | 1.2.6-r3 | Alpine 패키지 | MIT |
| musl-utils | 1.2.6-r3 | Alpine 패키지 | MIT AND BSD-2-Clause AND GPL-2.0-or-later |
| ncurses-terminfo-base | 6.6_p20260516-r0 | Alpine 패키지 | X11 |
| nss_wrapper | 1.1.12-r1 | Alpine 패키지 | BSD-3-Clause |
| readline | 8.3.3-r1 | Alpine 패키지 | GPL-3.0-or-later |
| scanelf | 1.3.9-r1 | Alpine 패키지 | GPL-2.0-only |
| ssl_client | 1.37.0-r31 | Alpine 패키지 | GPL-2.0-only |
| tzdata | 2026f-r0 | Alpine 패키지 | Public-Domain |
| xz-libs | 5.8.4-r0 | Alpine 패키지 | 0BSD / AND / GPL-2.0-or-later / LGPL-2.1-or-later / Public-Domain |
| zlib | 1.4-r0 | Alpine 패키지 | Zlib |
| zstd | 1.5.7-r2 | Alpine 패키지 | BSD-3-Clause OR GPL-2.0-or-later |
| zstd-libs | 1.5.7-r2 | Alpine 패키지 | BSD-3-Clause OR GPL-2.0-or-later |
| postgresql | 16.16 | 실행 파일 | PostgreSQL |
| github.com/moby/sys/user | v0.4.1 | Go 모듈 | Apache-2.0 |
| github.com/tianon/gosu | v1.20.0 | Go 모듈 | Apache-2.0 |
| golang.org/x/sys | v0.1.0 | Go 모듈 | BSD-3-Clause |
| stdlib | go1.24.6 | Go 모듈 | BSD-3-Clause |

## ClickHouse 24.8 (clickhouse/clickhouse-server:24.8-alpine)

구성요소 20개

| 이름 | 버전 | 종류 | 라이선스 |
|---|---|---|---|
| alpine-baselayout | 3.6.8-r1 | Alpine 패키지 | GPL-2.0-only |
| alpine-baselayout-data | 3.6.8-r1 | Alpine 패키지 | GPL-2.0-only |
| alpine-keys | 2.5-r0 | Alpine 패키지 | MIT |
| alpine-release | 3.21.3-r0 | Alpine 패키지 | MIT |
| apk-tools | 2.14.6-r3 | Alpine 패키지 | GPL-2.0-only |
| bash | 5.2.37-r0 | Alpine 패키지 | GPL-3.0-or-later |
| busybox | 1.37.0-r12 | Alpine 패키지 | GPL-2.0-only |
| busybox-binsh | 1.37.0-r12 | Alpine 패키지 | GPL-2.0-only |
| ca-certificates-bundle | 20241121-r1 | Alpine 패키지 | MPL-2.0 AND MIT |
| libcrypto3 | 3.3.3-r0 | Alpine 패키지 | Apache-2.0 |
| libncursesw | 6.5_p20241006-r3 | Alpine 패키지 | X11 |
| libssl3 | 3.3.3-r0 | Alpine 패키지 | Apache-2.0 |
| musl | 1.2.5-r9 | Alpine 패키지 | MIT |
| musl-utils | 1.2.5-r9 | Alpine 패키지 | MIT AND BSD-2-Clause AND GPL-2.0-or-later |
| ncurses-terminfo-base | 6.5_p20241006-r3 | Alpine 패키지 | X11 |
| readline | 8.2.13-r0 | Alpine 패키지 | GPL-3.0-or-later |
| scanelf | 1.3.8-r1 | Alpine 패키지 | GPL-2.0-only |
| ssl_client | 1.37.0-r12 | Alpine 패키지 | GPL-2.0-only |
| tzdata | 2025a-r0 | Alpine 패키지 | Public-Domain |
| zlib | 1.3.1-r2 | Alpine 패키지 | Zlib |

## Vector 0.43.1 (timberio/vector:0.43.1-alpine)

구성요소 16개

| 이름 | 버전 | 종류 | 라이선스 |
|---|---|---|---|
| alpine-baselayout | 3.6.5-r0 | Alpine 패키지 | GPL-2.0-only |
| alpine-baselayout-data | 3.6.5-r0 | Alpine 패키지 | GPL-2.0-only |
| alpine-keys | 2.4-r1 | Alpine 패키지 | MIT |
| apk-tools | 2.14.4-r0 | Alpine 패키지 | GPL-2.0-only |
| busybox | 1.36.1-r29 | Alpine 패키지 | GPL-2.0-only |
| busybox-binsh | 1.36.1-r29 | Alpine 패키지 | GPL-2.0-only |
| ca-certificates | 20240705-r0 | Alpine 패키지 | MPL-2.0 AND MIT |
| ca-certificates-bundle | 20240705-r0 | Alpine 패키지 | MPL-2.0 AND MIT |
| libcrypto3 | 3.3.2-r0 | Alpine 패키지 | Apache-2.0 |
| libssl3 | 3.3.2-r0 | Alpine 패키지 | Apache-2.0 |
| musl | 1.2.5-r0 | Alpine 패키지 | MIT |
| musl-utils | 1.2.5-r0 | Alpine 패키지 | MIT AND BSD-2-Clause AND GPL-2.0-or-later |
| scanelf | 1.3.7-r2 | Alpine 패키지 | GPL-2.0-only |
| ssl_client | 1.36.1-r29 | Alpine 패키지 | GPL-2.0-only |
| tzdata | 2024b-r0 | Alpine 패키지 | Public-Domain |
| zlib | 1.3.1-r1 | Alpine 패키지 | Zlib |
