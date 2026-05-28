#!/usr/bin/env node

import { MongoClient } from 'mongodb';
import { MongoServerError } from 'mongodb';
import fs from 'fs'; 
import QRCode from 'qrcode';
import express from 'express';
import { engine } from 'express-handlebars';
import axios from 'axios';
import bodyParser from 'body-parser';
import http from 'http';
import {
    pjclHex2BitArray,
    pjclBitArray2Hex,
    pjclRBG128Instantiate,
    pjclRBG128Reseed,
    pjclRBGGen,
    pjclHex2BigInt,
    pjclCurve_P256,
    pjclECDSAVerifyMsg
} from 'pjcl';
import {
    jsonUtilsObject2Hex,
    jsonUtilsHex2Object,
    jsonUtilsObject2BitArray
} from "./json-utils.js";

// making pjcl.js and browser-entropy.js available to views
//
// pjcl.js must be in dot for json-utils.js until i put json-utils on npm
// but it must be put there before running the demo, rather than copying to it
//
let pjclCopiedToStatic = false;
let browserEntropyCopiedToStatic = false;
let jsonUtilsCopiedToStatic = false;
//
fs.copyFile("./node_modules/pjcl/pjcl.js", "./static/pjcl.js", function(err) {
    if (err) throw new Error(err);
    pjclCopiedToStatic = true;
});
//
fs.copyFile("./node_modules/pjcl/browser-entropy.js", "./static/browser-entropy.js", function(err) {
    if (err) throw new Error(err);
    browserEntropyCopiedToStatic = true;
});
//
fs.copyFile("./json-utils.js", "./static/json-utils.js", function(err) {
    if (err) throw new Error(err);
    jsonUtilsCopiedToStatic = true;
});

// setting up a good source of entropy
//
const rbgStateObject = new Object();
const rbgSecurityStrength = 128;
const reseedPeriod = 604093; // a little over 10 minutes
//
function getDevRandomBits(bitLength, f) {
    const byteLength = bitLength / 8;
    const buf = Buffer.alloc(byteLength); 
    (function fillBuf(bufPos) {
        let remaining = byteLength - bufPos;
        if (remaining == 0) {
            f(buf.toString('hex'));
            return;
        }
        fs.open('/dev/random', 'r', function(err, fd) {
            if (err) throw new Error(err);
            fs.read(fd, buf, bufPos, remaining, 0, function(err, bytesRead) {
                if (err) throw new Error(err);
                bufPos += bytesRead;
                fs.close(fd, function(err) {
                    if (err) throw new Error(err);
                    fillBuf(bufPos);
                });
            });
        });
    })(0);
}
//
let rbgStateInitialized = false;
//
getDevRandomBits(rbgSecurityStrength, function(hex) {
    pjclRBG128Instantiate(rbgStateObject, pjclHex2BitArray(hex));
    rbgStateInitialized = true;            
    reseedPeriodically(reseedPeriod);
});
//
function reseedPeriodically(period) {
    setTimeout(getDevRandomBits, period, rbgSecurityStrength, function(hex) {
        pjclRBG128Reseed(rbgStateObject, pjclHex2BitArray(hex));
        reseedPeriodically(period);
    });
}

const connectionString = "mongodb://localhost:27017";
const mongoClient = new MongoClient(connectionString);

const ttl_for_cred_pres = 300; // 5 minutes
const ttl_for_licenses = 604800; // one week

let db, licenses, trafficStopSessions;
async function connectToDb() {
    await mongoClient.connect();
    db = mongoClient.db('trafficPoliceDb');

    licenses = db.collection('licenses');
    await licenses.createIndex(
	{ "createdAt": 1 },
	{ 
	    expireAfterSeconds: ttl_for_licenses,
	}
    );

    trafficStopSessions = db.collection('trafficStopSessions');
    await trafficStopSessions.createIndex(
        { createdAt: 1 },
        { expireAfterSeconds: ttl_for_cred_pres }
    );
    await trafficStopSessions.createIndex({ sessionId: 1 }, { unique: true });
}
connectToDb();

const cleanup = async () => {
  await mongoClient.close();
  process.exit(0);
};
process.on('SIGINT', cleanup);
process.on('SIGTERM', cleanup);

const app = express();
app.engine("handlebars", engine());
app.set("view engine", "handlebars");
app.set('views', './views');

http.createServer(app).listen(3050);
console.log("listening on port 3050");

app.use(express.static('static'));
app.use(bodyParser.urlencoded({ extended: true }));

app.use(function(req,res,next) {
    if (
	!pjclCopiedToStatic ||
        !browserEntropyCopiedToStatic ||
	!jsonUtilsCopiedToStatic ||
	!rbgStateInitialized    
    ) {
        res.status(503).send('SERVER BUSY, TRY AGAIN LATER');
    }
    else {
        next();
    }
});

app.get('/incorrect-proof-of-possession-signature.html',function(req,res) {
    res.render("message.handlebars", {
        msg: "Incorrect proof-of-possession signature"
    });
});

app.get('/incorrect-certificate-signature.html',function(req,res) {
    res.render("message.handlebars", {
        msg: "Incorrect certificate signature"
    });
});

const callbackEndpoint = "https://v5-rp-qr.pomcor.com/cred-presentation";

app.get('/', (req, res) => {
    res.render('setup.handlebars');
});

app.get('/officer-home-page.html', (req, res) => {
    res.render("officer-home-page.handlebars", {
	layout: 'layout-for-officer-home-page.handlebars'
    });
});

app.get('/initial-printer-popup.html', (req, res) => {
    res.render('initial-printer-popup.handlebars', {
	layout: 'layout-for-printer-popup.handlebars'
    });
});

app.get('/initial-phone-popup.html', (req, res) => {
    res.render('initial-phone-popup.handlebars', {
	layout: 'layout-for-phone-popup.handlebars'
    });
});

app.post('/print-qr-code', async (req, res) => {
    const patrolId = req.body.patrolId;
    const redirEndpoint = "https://v5-rp-qr.pomcor.com/redirGet2Post";
    const qrURL = `${redirEndpoint}?patrolId=${patrolId}`;
    const qrCodeImage = await QRCode.toDataURL(qrURL, {width: 200, height: 200});
    res.render('print-qr-code.handlebars', {
	layout: 'layout-for-QR-code',
        qrCodeImage,
        qrURL,
	patrolId
    });
});

app.get('/mdc-popup.html', (req, res) => {
    res.render('mdc-popup.handlebars', {
	layout: 'layout-for-mdc-popup.handlebars'
    });
});

app.get('/initial-iframe-contents.html', (req, res) => {
    res.render('initial-iframe-contents.handlebars')
});

app.post('/configure-display-iframe', (req, res) => {
    const patrolId = req.body.patrolId;
    res.render('configure-display-iframe', {
	patrolId
    });
});

app.get('/firstOfNewCertsForPatrolId', async (req, res) => {
    const patrolId = req.query.patrolId;
    const latestSessionId = req.query.latestSessionId;
    const result = await licenses.findOne({
	patrolId,
	sessionId: { $gt: latestSessionId }
    });
    if (result === null) {
	res.status(204).send();
    }
    else {
	res.json(result);
    }
});

// the URL in the QR code sends a GET request for presentation of the full disclosure certificate,
// which redirGet2Post converts to a POST request by means of JS redirection
//
app.get('/redirGet2Post', async (req, res) => {
    const patrolId = req.query.patrolId;
    const createdAt = new Date(); // js object that will be serialized as BSON in createdAt index
    const sessionId = createdAt.getTime(); // js number with integer value
    const challenge_hex = pjclBitArray2Hex(pjclRBGGen(rbgStateObject,rbgSecurityStrength,rbgSecurityStrength));
    await trafficStopSessions.insertOne({
        createdAt,
        sessionId,
	patrolId,
        challenge_hex
    });
    const credType = "fullDisclosure";
    res.render('redirGet2Post.handlebars', {
	sessionId,
	credType,
	challenge_hex,
	callbackEndpoint // JS constant declared in the outer block
    });
});

// the POST request is intercepted by the fetch event listener of
// the service worker of the edge server of the CI, as shown at
// v5-ci/static/sw.js
//
// the event listener uses the responseTemplate also shown at
//  v5-ci/static/sw.js to construct the consent page, which is
// displayed by the browser
//
// if user/subject/driver provides consent, the consent page retrieves
// the private key from localStorage and uses it sign the challenge
// and the callbackEndpoint and submit the signature, the full
// disclosure certificate, and the sessionId to the RP in a POST
// request that is received and verified by the fleet server as shown below
//
app.post('/cred-presentation', async (req, res) => {
    const r_hex = req.body.r_hex;
    const r = pjclHex2BigInt(r_hex); // r component of the signature
    const s_hex = req.body.s_hex;
    const s = pjclHex2BigInt(s_hex); // s component of the signature
    const cert_hex = req.body.cert_hex;
    const chain_hex = req.body.chain_hex;
    const sessionId = req.body.sessionId;
    const sessionQuery = { sessionId: Number(sessionId) };
    const session = await trafficStopSessions.findOne(sessionQuery);
    const createdAt = session.createdAt;
    const patrolId = session.patrolId;
    const challenge_hex = session.challenge_hex;
    const toBeSigned_object = {
        challenge_hex,
        callbackEndpoint // JS constant declared in the outer block
    }
    const toBeSigned = jsonUtilsObject2BitArray(toBeSigned_object);
    const signedCert_object = jsonUtilsHex2Object(cert_hex);
    const subjectPubKey = signedCert_object.subjectPubKey;
    const Q_x_hex = subjectPubKey.Q_x_hex;
    const Q_y_hex = subjectPubKey.Q_y_hex;
    const x = pjclHex2BigInt(Q_x_hex);
    const y = pjclHex2BigInt(Q_y_hex);
    const Q = {x:x, y:y, z:[1]};
    if (!pjclECDSAVerifyMsg(pjclCurve_P256,Q,toBeSigned,r,s)) {
	res.redirect(303, "/incorrect-proof-of-possession-signature.html");
        return;
    }
    // the signature in the certificate has been computed
    // by the issuer on the unsigned certificate, and can be
    // verified using the issuer's public key, which can be found
    // in the CA certificate element of the certificate chain
    //
    const chain = jsonUtilsHex2Object(chain_hex);
    const issuerPubKey = chain.caCert.subjectPubKey;
    const issuer_x = pjclHex2BigInt(issuerPubKey.Q_x_hex);
    const issuer_y = pjclHex2BigInt(issuerPubKey.Q_y_hex);
    const issuer_Q = {x:issuer_x, y:issuer_y, z:[1]};
    //
    // deriving the unsigned certificate from the signed certificate
    //
    const unsignedCert_object = {
	issuer: signedCert_object.issuer,
	validity: signedCert_object.validity,
	attributes: signedCert_object.attributes,
	subjectPubKey: signedCert_object.subjectPubKey
    };
    const unsignedCert = jsonUtilsObject2BitArray(unsignedCert_object);
    //
    // retrieving the signature from the certificate
    //
    const issuer_r = pjclHex2BigInt(signedCert_object.signatureOnFdCert.r_hex);
    const issuer_s = pjclHex2BigInt(signedCert_object.signatureOnFdCert.s_hex);
    //
    // verifying the certificate signature
    //
    if (pjclECDSAVerifyMsg(pjclCurve_P256,issuer_Q,unsignedCert,issuer_r,issuer_s)) {
	console.log("certificate signature verified");
    }
    else {
	res.redirect(303, "/incorrect-certificate-signature.html");
	return;
    }

    // verifying that the root certificate is self-signed
    //
    const rootCert = chain.rootCert;
    const unsignedRootCert_object = {
	issuer: rootCert.issuer,
	validity: rootCert.validity,
	subject: rootCert.subject,
	subjectPubKey: rootCert.subjectPubKey
    };
    const unsignedRootCert = jsonUtilsObject2BitArray(unsignedRootCert_object);
    const root_x = pjclHex2BigInt(rootCert.subjectPubKey.Q_x_hex);
    const root_y = pjclHex2BigInt(rootCert.subjectPubKey.Q_y_hex);
    const root_Q = { x:root_x, y:root_y, z:[1] };
    const root_r = pjclHex2BigInt(rootCert.signature.r_hex);
    const root_s = pjclHex2BigInt(rootCert.signature.s_hex);
    if (!pjclECDSAVerifyMsg(pjclCurve_P256,root_Q,unsignedRootCert,root_r,root_s)) {
	res.redirect(303, "/incorrect-self-signature.html");
	return;
    };
    await licenses.insertOne({
        createdAt, // provides iso date
	sessionId, // provides ordering relation
	patrolId,
	cert_hex
    });
    res.render('credential-presented.handlebars');
});

app.use(function(req,res) {
    res.status(404).send('NOT FOUND');
});
app.use(function(err,req,res,next) {
    console.log("Error: " + err.stack);
    res.status(500).send('INTERNAL ERROR');
});
