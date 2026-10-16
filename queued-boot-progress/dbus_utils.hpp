/*
 * SPDX-FileCopyrightText: Copyright (c) 2021-2024 NVIDIA CORPORATION &
 * AFFILIATES. All rights reserved. SPDX-License-Identifier: Apache-2.0
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 * http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

#pragma once

#include <sdbusplus/async.hpp>

#include <map>
#include <memory>
#include <string>
#include <tuple>
#include <variant>
#include <vector>

using PropertiesChangedTuple = std::tuple<
    std::string,
    std::map<std::string, std::variant<std::string, int32_t, uint32_t, bool>>,
    std::vector<std::string>>;

sdbusplus::async::task<std::string> getDbusProperty(
    sdbusplus::async::context& ctx, const char* service, const char* path,
    const char* interface, const char* property);

sdbusplus::async::task<PropertiesChangedTuple> waitForDbusPropertiesChanged(
    sdbusplus::async::match& match);

/** Set a property on a D-Bus object. */
template <typename T>
inline sdbusplus::async::task<void> setDbusProperty(
    sdbusplus::async::context& ctx, const char* service, const char* path,
    const char* interface, const char* property, const T& value)
{
    auto proxy =
        sdbusplus::async::proxy().service(service).path(path).interface(
            interface);
    co_await proxy.set_property(ctx, property, value);
}

sdbusplus::async::task<std::vector<std::string>> getSubTreePaths(
    sdbusplus::async::context& ctx, const std::string& subtree, int32_t depth,
    const std::vector<std::string>& interfaces);

struct IDbusPropertyAccess
{
    virtual sdbusplus::async::task<std::string> getProperty(
        const char* service, const char* path, const char* interface,
        const char* property) = 0;
    virtual sdbusplus::async::task<PropertiesChangedTuple>
        waitForPropertiesChanged(const std::string& path,
                                 const std::string& interface) = 0;
    virtual sdbusplus::async::task<void> setProperty(
        const char* service, const char* path, const char* interface,
        const char* property, const std::string& value) = 0;
    virtual sdbusplus::async::task<void> setProperty(
        const char* service, const char* path, const char* interface,
        const char* property, uint64_t value) = 0;
    virtual ~IDbusPropertyAccess() = default;
};

struct DbusPropertyAccess : IDbusPropertyAccess
{
    explicit DbusPropertyAccess(sdbusplus::async::context& c) : ctx(c) {}
    sdbusplus::async::task<std::string> getProperty(
        const char* service, const char* path, const char* interface,
        const char* property) override;
    sdbusplus::async::task<PropertiesChangedTuple> waitForPropertiesChanged(
        const std::string& path, const std::string& interface) override;
    sdbusplus::async::task<void> setProperty(
        const char* service, const char* path, const char* interface,
        const char* property, const std::string& value) override;
    sdbusplus::async::task<void> setProperty(
        const char* service, const char* path, const char* interface,
        const char* property, uint64_t value) override;
    sdbusplus::async::context& ctx;

  private:
    std::map<std::string, sdbusplus::async::match> propertyMatches;
};

/** Return the number of unique leaf path components in @p paths.
 *  Used to deduplicate CPU inventory paths that Entity Manager may publish
 *  under multiple subtrees (e.g. .../component/CPU_0 and .../cpu/CPU_0). */
size_t countUniqueLeafPaths(const std::vector<std::string>& paths);
