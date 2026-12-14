import ipaddr from 'ipaddr.js'

export function ipToInt(ipAddress: string) {
  const parts = ipAddress.split('.').map((part) => Number.parseInt(part, 10))
  if (parts.length !== 4 || parts.some((part) => !Number.isFinite(part) || part < 0 || part > 255)) {
    throw new Error(`Invalid IPv4 address: ${ipAddress}`)
  }
  return (
    ((parts[0] << 24) >>> 0) +
    ((parts[1] << 16) >>> 0) +
    ((parts[2] << 8) >>> 0) +
    (parts[3] >>> 0)
  )
}

export function intToIp(value: number) {
  const normalized = value >>> 0
  return [
    (normalized >>> 24) & 255,
    (normalized >>> 16) & 255,
    (normalized >>> 8) & 255,
    normalized & 255,
  ].join('.')
}

export function cidrBounds(cidr: string) {
  const match = /^(\d{1,3}(?:\.\d{1,3}){3})\/(0|[1-9]|[12]\d|3[0-2])$/.exec(cidr.trim())
  if (!match) {
    throw new Error(`Invalid CIDR block: ${cidr}`)
  }
  const networkAddress = match[1]
  const prefix = Number.parseInt(match[2], 10)
  const address = ipToInt(networkAddress)
  const mask =
    prefix === 0
      ? 0
      : prefix === 32
        ? 0xffffffff
        : (0xffffffff << (32 - prefix)) >>> 0
  const network = (address & mask) >>> 0
  const size = 2 ** (32 - prefix)
  return {
    network,
    broadcast: network + size - 1,
    prefix,
    size,
  }
}

export function canonicalizeIpv4Cidr(cidr: string) {
  const { network, prefix } = cidrBounds(cidr)
  return `${intToIp(network)}/${prefix}`
}

export function canonicalizeIpCidr(cidr: string) {
  const trimmed = cidr.trim()
  if (!trimmed.includes(':')) return canonicalizeIpv4Cidr(trimmed)
  if (trimmed.includes('%')) throw new Error(`Invalid IPv6 CIDR block: ${cidr}`)

  const [address, prefix] = ipaddr.parseCIDR(trimmed)
  if (address.kind() !== 'ipv6') throw new Error(`Invalid IPv6 CIDR block: ${cidr}`)
  const bytes = address.toByteArray()
  const fullBytes = Math.floor(prefix / 8)
  const remainingBits = prefix % 8
  if (remainingBits > 0) {
    bytes[fullBytes] &= (0xff << (8 - remainingBits)) & 0xff
  }
  for (let index = fullBytes + (remainingBits > 0 ? 1 : 0); index < bytes.length; index += 1) {
    bytes[index] = 0
  }
  return `${ipaddr.fromByteArray(bytes).toString()}/${prefix}`
}

export function compareIpAddresses(left: string, right: string) {
  if (!left.includes(':') && !right.includes(':')) {
    return ipToInt(left) - ipToInt(right)
  }
  if (!left.includes(':') || !right.includes(':')) {
    throw new Error('Cannot compare IP addresses from different families.')
  }
  const leftBytes = ipaddr.parse(left).toByteArray()
  const rightBytes = ipaddr.parse(right).toByteArray()
  for (let index = 0; index < leftBytes.length; index += 1) {
    if (leftBytes[index] !== rightBytes[index]) {
      return leftBytes[index] - rightBytes[index]
    }
  }
  return 0
}

export function cidrOverlaps(left: string, right: string) {
  const [leftAddress, leftPrefix] = ipaddr.parseCIDR(canonicalizeIpCidr(left))
  const [rightAddress, rightPrefix] = ipaddr.parseCIDR(canonicalizeIpCidr(right))
  return leftAddress.kind() === rightAddress.kind() &&
    leftAddress.match(rightAddress, Math.min(leftPrefix, rightPrefix))
}

export function cidrContainsIp(cidr: string, ipAddress: string) {
  try {
    if (cidr.includes(':')) {
      const [network, prefix] = ipaddr.parseCIDR(canonicalizeIpCidr(cidr))
      const address = ipaddr.parse(ipAddress)
      return network.kind() === 'ipv6' &&
        address.kind() === 'ipv6' &&
        address.match(network, prefix)
    }
    if (ipAddress.includes(':')) return false
    const { network, broadcast } = cidrBounds(cidr)
    const target = ipToInt(ipAddress)
    return target >= network && target <= broadcast
  } catch {
    return false
  }
}

export function cidrHostBounds(cidr: string) {
  const { network, broadcast, prefix } = cidrBounds(cidr)
  if (prefix >= 31) {
    return { firstHost: network, lastHost: broadcast }
  }
  return { firstHost: network + 1, lastHost: broadcast - 1 }
}

export function cidrContainsHostIp(cidr: string, ipAddress: string) {
  try {
    if (cidr.includes(':')) return cidrContainsIp(cidr, ipAddress)
    const { firstHost, lastHost } = cidrHostBounds(cidr)
    const target = ipToInt(ipAddress)
    return target >= firstHost && target <= lastHost
  } catch {
    return false
  }
}

export function ipv4MaskToPrefix(mask: string) {
  const bits = ipToInt(mask)
  if (bits === 0) return 0
  let prefix = 0
  let value = bits
  while (value & 0x80000000) {
    prefix += 1
    value = (value << 1) >>> 0
  }
  if (value !== 0) return null
  return prefix
}

export function networkAddress(ipAddress: string, prefix: number) {
  const mask = prefix === 0 ? 0 : (0xffffffff << (32 - prefix)) >>> 0
  return intToIp(ipToInt(ipAddress) & mask)
}

export function buildIpv4Cidr(ipAddress: string, netmask: string) {
  const prefix = ipv4MaskToPrefix(netmask)
  if (prefix == null) return null
  const network = networkAddress(ipAddress, prefix)
  return `${network}/${prefix}`
}

export function oidSuffixToIpv4(oid: string, columnOid: string) {
  const normalized = oid.replace(/^\./, '')
  const prefix = columnOid.replace(/^\./, '')
  if (!normalized.startsWith(`${prefix}.`)) return null
  const suffix = normalized.slice(prefix.length + 1)
  const parts = suffix.split('.').map((part) => Number.parseInt(part, 10))
  if (parts.length !== 4 || parts.some((part) => !Number.isFinite(part) || part < 0 || part > 255)) {
    return null
  }
  return parts.join('.')
}
