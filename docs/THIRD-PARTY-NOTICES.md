# Third-party notices

VulnOps Community Edition's source release declares upstream dependencies in the [frontend lockfile](../frontend/package-lock.json) and the Python [production](../backend/requirements.lock) and [development](../backend/requirements-dev.lock) locks. Those files identify the exact dependency versions. npm and PyPI install the upstream distributions and their licence files. The project [MIT License](../LICENSE) applies to project-owned material.

| Component | Licence recorded by upstream |
| --- | --- |
| Next.js, React, React DOM, Axios, js-cookie and Tiptap modules | MIT |
| Lucide React | ISC |
| TypeScript and the TypeScript ESLint utilities | Apache-2.0 for TypeScript, MIT for the utilities |
| FastAPI, Starlette, Pydantic, SQLAlchemy, Alembic, redis-py, OpenPyXL and python-pptx | MIT |
| Celery, Kombu, HTTPX and XlsxWriter | BSD family |
| Cryptography and Packaging | Apache-2.0 or BSD terms, as recorded by the respective distributions |
| psycopg2-binary | LGPL family |
| Certifi | MPL-2.0 |
| Lightning CSS and axe-core | MPL-2.0 |
| sharp and the optional platform distributions of libvips | Apache-2.0 and LGPL-3.0-or-later components, with platform terms recorded in npm metadata |
| Can I Use data via caniuse-lite | CC BY 4.0. Credit to the Can I Use project and contributors. [Upstream licence](https://github.com/browserslist/caniuse-lite/blob/main/LICENSE) |

The lockfiles also include permissively licensed components recorded under ISC, BSD, PSF, Blue Oak, Python Software Foundation, CC0 and other upstream terms. Check the installed package licence and notice files for the authoritative text, platform-specific libraries and binary wheel notices. Keep the required attribution, licence texts and source offers when separately distributing a built bundle, dependency tree or container containing those components. This release is a source distribution.

The repository SVG and ICO favicons are project branding cleared for redistribution by the author. The application uses system font fallbacks and includes no bundled font files. The screenshots use the application and fictional data generated or entered in the validation environment.
