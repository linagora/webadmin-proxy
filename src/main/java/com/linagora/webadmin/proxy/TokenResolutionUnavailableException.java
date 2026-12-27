/********************************************************************
 *  Webadmin Proxy                                                   *
 *                                                                   *
 *  Copyright (C) 2025 Linagora                                      *
 *                                                                   *
 *  This program is free software: you can redistribute it and/or   *
 *  modify it under the terms of the GNU Affero General Public       *
 *  License as published by the Free Software Foundation, either     *
 *  version 3 of the License, or (at your option) any later version. *
 *                                                                   *
 *  https://www.gnu.org/licenses/agpl-3.0.en.html                   *
 ********************************************************************/
package com.linagora.webadmin.proxy;

/**
 * The OIDC provider cannot check this token now, too many being checked already or no answer coming: the caller may retry.
 */
public class TokenResolutionUnavailableException extends RuntimeException {

    public TokenResolutionUnavailableException(String message) {
        super(message);
    }
}
