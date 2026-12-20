package com.usbanywhere.security

import org.bouncycastle.asn1.ASN1Integer
import org.bouncycastle.asn1.DERBitString
import org.bouncycastle.asn1.x500.X500Name
import org.bouncycastle.asn1.x509.AlgorithmIdentifier
import org.bouncycastle.asn1.x509.BasicConstraints
import org.bouncycastle.asn1.x509.Certificate
import org.bouncycastle.asn1.x509.ExtendedKeyUsage
import org.bouncycastle.asn1.x509.Extension
import org.bouncycastle.asn1.x509.ExtensionsGenerator
import org.bouncycastle.asn1.x509.KeyPurposeId
import org.bouncycastle.asn1.x509.KeyUsage
import org.bouncycastle.asn1.x509.SubjectPublicKeyInfo
import org.bouncycastle.asn1.x509.Time
import org.bouncycastle.asn1.x509.V3TBSCertificateGenerator
import org.bouncycastle.asn1.x509.Validity
import org.bouncycastle.asn1.x9.X9ObjectIdentifiers
import java.math.BigInteger
import java.security.KeyPair
import java.security.SecureRandom
import java.security.Signature
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import java.util.Date

internal fun serverCertificate(pair: KeyPair): X509Certificate {
    val now = System.currentTimeMillis()
    return issueLeaf(pair, "CN=USBAnywhere Android", KeyPurposeId.id_kp_serverAuth,
        Date(now - 60_000), Date(now + 3 * 365 * 86_400_000L))
}

// KeyGenParameterSpec cannot request a serverAuth EKU. BC only encodes X.509.
// Signing stays with the platform JCA provider, including for non-exportable keys.
internal fun issueLeaf(
    pair: KeyPair, subject: String, role: KeyPurposeId, from: Date, until: Date
): X509Certificate {
    val name = X500Name(subject)
    val algorithm = AlgorithmIdentifier(X9ObjectIdentifiers.ecdsa_with_SHA256)
    val extensions = ExtensionsGenerator().apply {
        addExtension(Extension.basicConstraints, true, BasicConstraints(false))
        addExtension(Extension.keyUsage, true, KeyUsage(KeyUsage.digitalSignature))
        addExtension(Extension.extendedKeyUsage, false, ExtendedKeyUsage(role))
    }
    val tbs = V3TBSCertificateGenerator().apply {
        setSubject(name)
        setIssuer(name)
        setSerialNumber(ASN1Integer(BigInteger(159, SecureRandom()).setBit(158)))
        setValidity(Validity(Time(from), Time(until)))
        setSignature(algorithm)
        setSubjectPublicKeyInfo(SubjectPublicKeyInfo.getInstance(pair.public.encoded))
        setExtensions(extensions.generate())
    }.generateTBSCertificate()
    val signature = Signature.getInstance("SHA256withECDSA").run {
        initSign(pair.private)
        update(tbs.encoded)
        sign()
    }
    val cert = Certificate(tbs, algorithm, DERBitString(signature))
    return CertificateFactory.getInstance("X.509").generateCertificate(cert.encoded.inputStream()) as X509Certificate
}
