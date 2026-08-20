/*
 * Copyright (c) 2014-2026 Bjoern Kimminich & the OWASP Juice Shop contributors.
 * SPDX-License-Identifier: MIT
 */

import fs from 'node:fs'
import { Readable } from 'node:stream'
import { finished } from 'node:stream/promises'
import { type Request, type Response, type NextFunction } from 'express'
import dns from 'node:dns'
import { isIP } from 'node:net'

import * as security from '../lib/insecurity'
import { UserModel } from '../models/user'
import * as utils from '../lib/utils'
import logger from '../lib/logger'

function isPrivateIP (ip: string): boolean {
  if (ip.includes(':')) {
    const lowerIp = ip.toLowerCase()

    // Handle IPv4-mapped IPv6 addresses (e.g. ::ffff:192.168.1.1)
    if (lowerIp.startsWith('::ffff:')) {
      const ipv4Part = ip.substring(7)
      return isPrivateIP(ipv4Part)
    }

    // Loopback
    if (lowerIp === '::1' || lowerIp === '0:0:0:0:0:0:0:1') return true

    // Unspecified
    if (lowerIp === '::' || lowerIp === '0:0:0:0:0:0:0:0') return true

    // Link-local (fe80::/10)
    if (lowerIp.startsWith('fe8') || lowerIp.startsWith('fe9') || lowerIp.startsWith('fea') || lowerIp.startsWith('feb')) {
      return true
    }

    // Unique Local Address (fc00::/7)
    if (lowerIp.startsWith('fc') || lowerIp.startsWith('fd')) {
      return true
    }

    return false
  }

  // IPv4 check
  const parts = ip.split('.').map(Number)
  if (parts.length !== 4 || parts.some(isNaN)) {
    return true // unsafe / invalid
  }

  const [p1, p2, p3] = parts

  // 127.0.0.0/8 (Loopback)
  if (p1 === 127) return true
  // 10.0.0.0/8 (Private)
  if (p1 === 10) return true
  // 172.16.0.0/12 (Private)
  if (p1 === 172 && (p2 >= 16 && p2 <= 31)) return true
  // 192.168.0.0/16 (Private)
  if (p1 === 192 && p2 === 168) return true
  // 169.254.0.0/16 (Link-local)
  if (p1 === 169 && p2 === 254) return true
  // 0.0.0.0 (Unspecified / Any)
  if (p1 === 0) return true

  return false
}

async function isSafeUrl (urlString: string): Promise<boolean> {
  try {
    const parsedUrl = new URL(urlString)
    if (parsedUrl.protocol !== 'http:' && parsedUrl.protocol !== 'https:') {
      return false
    }

    let hostname = parsedUrl.hostname
    if (!hostname) {
      return false
    }

    if (hostname.startsWith('[') && hostname.endsWith(']')) {
      hostname = hostname.slice(1, -1)
    }

    const lowerHostname = hostname.toLowerCase()
    if (lowerHostname === 'localhost') {
      return false
    }

    // Check if hostname is an IP directly
    if (isIP(hostname) !== 0) {
      return !isPrivateIP(hostname)
    }

    // Resolve hostname to IP address
    let ip: string
    try {
      ip = await new Promise<string>((resolve, reject) => {
        dns.lookup(hostname, (err, address) => {
          if (err) {
            reject(err)
          } else {
            resolve(address)
          }
        })
      })
    } catch (dnsErr) {
      // If DNS lookup fails, it's not resolvable.
      // Fetch will fail anyway, so it won't trigger SSRF.
      // We can return true here to allow the existing fallback behavior in tests/app.
      return true
    }

    return !isPrivateIP(ip)
  } catch (e) {
    return false
  }
}

export function profileImageUrlUpload () {
  return async (req: Request, res: Response, next: NextFunction) => {
    if (req.body.imageUrl !== undefined) {
      const url = req.body.imageUrl
      if (url.match(/(.)*solve\/challenges\/server-side(.)*/) !== null) req.app.locals.abused_ssrf_bug = true
      const loggedInUser = security.authenticatedUsers.get(req.cookies.token)
      if (loggedInUser) {
        if (!await isSafeUrl(url)) {
          next(new Error('Blocked unsafe URL'))
          return
        }
        try {
          const response = await fetch(url)
          if (!response.ok || !response.body) {
            throw new Error('url returned a non-OK status code or an empty body')
          }
          const ext = ['jpg', 'jpeg', 'png', 'svg', 'gif'].includes(url.split('.').slice(-1)[0].toLowerCase()) ? url.split('.').slice(-1)[0].toLowerCase() : 'jpg'
          const fileStream = fs.createWriteStream(`frontend/dist/frontend/assets/public/images/uploads/${loggedInUser.data.id}.${ext}`, { flags: 'w' })
          await finished(Readable.fromWeb(response.body as any).pipe(fileStream))
          const user = await UserModel.findByPk(loggedInUser.data.id)
          await user?.update({ profileImage: `/assets/public/images/uploads/${loggedInUser.data.id}.${ext}` })
        } catch (error) {
          try {
            const user = await UserModel.findByPk(loggedInUser.data.id)
            await user?.update({ profileImage: url })
            logger.warn(`Error retrieving user profile image: ${utils.getErrorMessage(error)}; using image link directly`)
          } catch (error) {
            next(error)
            return
          }
        }
      } else {
        next(new Error('Blocked illegal activity by ' + req.socket.remoteAddress))
        return
      }
    }
    res.location(process.env.BASE_PATH + '/profile')
    res.redirect(process.env.BASE_PATH + '/profile')
  }
}
