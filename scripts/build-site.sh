#!/bin/sh
# Builds the documentation site into _site: README.md as the front page and
# docs/ as the rest. The toolchain is pinned here and run with uvx, so it
# stays out of the agent's own dependencies and lock file.
set -eu
rm -rf _build _site
mkdir -p _build
cp -r docs _build/docs
# The README links into docs/ and to the repository's files; on the site it
# sits beside the pages it links to.
sed -e 's#](docs/#](#g' \
    -e 's#](LICENSE)#](https://github.com/waldur/waldur-drim-agent/blob/main/LICENSE)#g' \
    README.md > _build/docs/index.md
uvx --from 'mkdocs==1.6.1' \
    --with 'mkdocs-materialx==10.1.8' \
    --with 'pymdown-extensions==11.0.1' \
    mkdocs build --strict
# Served as is: no Jekyll processing of the files.
touch _site/.nojekyll
