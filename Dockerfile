# Copyright 2024 PQCA
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.
#
# SPDX-License-Identifier: Apache-2.0

FROM golang:1.26-alpine AS builder

WORKDIR /app

# Install ca-certificates and git
RUN sed -i 's/https:/http:/g' /etc/apk/repositories && apk add --no-cache ca-certificates git && update-ca-certificates

# Set environment variables to bypass SSL verification
ENV GIT_SSL_NO_VERIFY=true
ENV GOPROXY=https://proxy.golang.org,direct
ENV GOINSECURE=*
ENV GONOSUMDB=*

RUN go install github.com/google/go-licenses/v2@v2.0.1

COPY go.mod go.sum ./
RUN go mod download -x
COPY . ./

RUN CGO_ENABLED=0 GOOS=linux go build -o ./cbomkit-theia

# Collect the license files of all linked dependencies. go-licenses needs GOROOT to
# recognize standard library packages.
RUN GOROOT=$(go env GOROOT) CGO_ENABLED=0 GOOS=linux go-licenses save . --save_path=/licenses \
    && cp LICENSE /licenses/LICENSE

FROM alpine

WORKDIR /app

COPY --from=builder /app/cbomkit-theia /app
COPY --from=builder /licenses /licenses

ENTRYPOINT ["/app/cbomkit-theia"]
