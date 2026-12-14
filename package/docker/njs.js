/*
 * This Source Code Form is subject to the terms of the Mozilla Public License,
 * v. 2.0. If a copy of the MPL was not distributed with this file, You can
 * obtain one at https://www.bahmni.org/license/mplv2hd.
 *
 * Copyright 2026. 
 */

// Collapses `.` and `..` segments by hand (njs does not reliably ship Node's
// `path` module), so a path with more `..` segments than real ones can never
// escape above the root: popping an empty stack is a no-op, not an escape.
function normalizePath(path) {
	const parts = path.split('/')
	const stack = []
	for (let i = 0; i < parts.length; i++) {
		const part = parts[i]
		if (part === '' || part === '.') continue
		if (part === '..') {
			stack.pop()
		} else {
			stack.push(part)
		}
	}
	return '/' + stack.join('/')
}

const ALLOWED_DOCUMENT_ROOTS = ['/document_images/', '/uploaded_results/', '/uploaded-files/']

function isWithinAllowedRoot(path) {
	for (let i = 0; i < ALLOWED_DOCUMENT_ROOTS.length; i++) {
		if (path.indexOf(ALLOWED_DOCUMENT_ROOTS[i]) === 0) return true
	}
	return false
}

function getRequestedDocumentPath(request) {
	const decodedPath = decodeURI(request.args["requested_document"])
	const resolved = normalizePath(decodedPath)
	request.headersOut["x-requested-documents"] = resolved
	return resolved
}

function isAuthorized(userPrivileges) {
	const authorizedPrivileges = [
		"app:clinical",
		"app:patient-documents",
		"app:document-upload",
	]

	for (
		let privilegeIndex = 0;
		privilegeIndex < userPrivileges.length;
		privilegeIndex++
	)
		if (authorizedPrivileges.includes(userPrivileges[privilegeIndex].name))
			return true
	return false
}


function auth(request) {
	const documentPath = getRequestedDocumentPath(request)
	if (!isWithinAllowedRoot(documentPath)) {
		request.log(`Refused document request outside the allowed document roots: ${documentPath}`)
		request.return(403)
		return
	}
	request.log(`Authenticating for Document request: ${documentPath}`)
	request.subrequest(
		`/openmrs/session/verify`,
		{ method: "GET" },
		function (res) {
			if (res.status === 200) {
				const jsonData = JSON.parse(res.responseText)
				if (
					jsonData.authenticated && jsonData.user.privileges &&
					isAuthorized(jsonData.user.privileges)
				) {
					request.log(`User session is valid`)
					request.internalRedirect(
						`/document/fetch?requested_document=${documentPath}`
					)
				} else request.return(403)
				
			} else {
				request.error(`User session is invalid - Access Denied`)
				request.return(res.status, res.body)
			}
		}
	)
}

export default {
	getRequestedDocumentPath,
	auth,
}
