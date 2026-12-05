# Skill: XXE (XML External Entity)

## Where XXE Lives
SOAP endpoints accepting XML
SVG file uploads
DOCX/XLSX/PPTX file uploads (they contain XML)
XML-based API endpoints
RSS/Atom feed parsers

## Basic File Read
In XML body, inject DOCTYPE with ENTITY pointing to file:///etc/passwd
Then reference the entity in the XML content
Check if file contents appear in response

## Blind OOB XXE
Inject DOCTYPE with external DTD hosted on your server
DTD contains entity that sends file contents to your server
Use Burp Collaborator or interactsh for OOB detection

## SVG XXE
Upload SVG with DOCTYPE injection
If server processes SVG (resize, preview), it may parse XML entities
Check response for file contents or Collaborator pingback

## DOCX XXE
Create DOCX file, inject XXE into word/document.xml
Upload to file processing endpoints
If server previews or processes DOCX, may trigger XXE

## Bypass Techniques
UTF-16 encoding
Parameter entities via external DTD
Nested entities
PHP wrappers for binary file read