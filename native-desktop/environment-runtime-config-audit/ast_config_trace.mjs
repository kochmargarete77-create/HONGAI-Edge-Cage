// Self-owned bounded ESTree projection. Only the pinned parser is imported;
// factory input is parsed as text, never imported/evaluated/executed.
import { createHash } from 'node:crypto';
import { readFile, lstat } from 'node:fs/promises';
import { pathToFileURL } from 'node:url';
import path from 'node:path';

const PARSER_SHA = 'b4c8c70200e72bae33cf1085e0ecb1e792c1b6924ed50cab817caf14f51bb249';
const MAX_INPUT = 16 * 1024 * 1024;
const MAX_FIXTURE = 64 * 1024;
const FIXED_ENTRIES = ['.vite/build/index.pre.js', '.vite/build/index.chunk-zlLu4KiP.js'];
const KNOWN_STRINGS = new Set(['developer_settings.json','claude_desktop_config.json','allowDevTools','userData','appData','home','Claude','Claude-Data','production','development','darwin','win32','linux','utf8','utf-8','electron','node:electron','path','node:path','fs','node:fs','os','node:os','./index.pre.js','CLAUDE_USER_DATA_DIR','LOCALAPPDATA','APPDATA','NODE_ENV','toggleDevTools','reload','forceReload']);
const KNOWN_PROPS = new Set(['getPath','setPath','join','resolve','dirname','basename','readFileSync','readFile','existsSync','parse','stringify','app','default','env','platform','isPackaged','allowDevTools','openDevTools','toggleDevTools','webContents','role','accelerator','enabled','visible','click','register','registerAll','globalShortcut','on','once','whenReady','then','catch','get','set','boolean','optional','object','merge','safeParse','CLAUDE_USER_DATA_DIR','LOCALAPPDATA','APPDATA','NODE_ENV']);
const GLOBALS = new Set(['process','JSON','require','Object','String','Boolean','module','exports','globalThis','window']);
const PRIMARY = new Set(['developer_settings.json','claude_desktop_config.json','allowDevTools','CLAUDE_USER_DATA_DIR']);
const API = new Set(['getPath','setPath','openDevTools','toggleDevTools']);
const FUNCTION_TYPES = new Set(['FunctionDeclaration','FunctionExpression','ArrowFunctionExpression']);
const sha = value => createHash('sha256').update(value).digest('hex');
const sym = (name, prefix='name') => ({kind:prefix,sha256:sha(name)});
const position = node => ({start:node.start,end:node.end});
const isNode = x => x && typeof x === 'object' && typeof x.type === 'string';
const children = node => {
  const result=[];
  for (const [key,value] of Object.entries(node)) {
    if (key==='loc'||key==='range'||key==='raw') continue;
    if (isNode(value)) result.push(value);
    else if (Array.isArray(value)) for (const part of value) if (isNode(part)) result.push(part);
  }
  return result;
};
const propName = node => !node ? null : node.type==='Identifier' ? node.name : node.type==='Literal' && typeof node.value==='string' ? node.value : null;
const memberName = node => node?.type==='MemberExpression' ? ((!node.computed&&node.property.type==='Identifier')?node.property.name:(node.property.type==='Literal'&&typeof node.property.value==='string'?node.property.value:null)) : null;
const shortCut = value => {
  if(typeof value!=='string'||value.length>96) return null;
  const parts=value.split('+');const key=parts.pop();
  if(!['I','J','C','F12'].includes(key)||parts.length<1||parts.length>5||!parts.every(x=>['CommandOrControl','CmdOrCtrl','Command','Cmd','Control','Ctrl','Shift','Alt','Option','Super','Meta'].includes(x))) return null;
  return {kind:'KnownShortcut',modifiers:parts,key};
};

async function main() {
  const args=process.argv.slice(2);const get=k=>{const i=args.indexOf(k);return i<0?null:args[i+1];};
  if(args.some((v,i)=>i%2===0&&!['--parser','--entry'].includes(v))||args.length!==4) throw new Error('AST_ARGUMENTS_INVALID');
  const parserPath=get('--parser'),entry=get('--entry');const fixture=entry==='fixture';
  if(!fixture&&(!FIXED_ENTRIES.includes(entry)||process.platform!=='darwin'||process.env.GITHUB_ACTIONS!=='true'||process.env.RUNNER_ENVIRONMENT!=='github-hosted')) throw new Error('AST_FACTORY_DISPOSABLE_MAC_CI_ONLY');
  if(!parserPath||!path.isAbsolute(parserPath)) throw new Error('AST_VERIFIED_PARSER_PATH_REQUIRED');
  const ps=await lstat(parserPath);if(!ps.isFile()||ps.isSymbolicLink()||ps.size!==229792) throw new Error('AST_PARSER_NOT_PINNED');
  const parserBytes=await readFile(parserPath);if(sha(parserBytes)!==PARSER_SHA) throw new Error('AST_PARSER_NOT_PINNED');
  const acorn=await import(pathToFileURL(parserPath).href);
  if(acorn.version!=='8.15.0') throw new Error('AST_PARSER_VERSION_MISMATCH');
  const buffers=[];let length=0;for await(const data of process.stdin){length+=data.length;if(length>(fixture?MAX_FIXTURE:MAX_INPUT))throw new Error('AST_INPUT_LIMIT');buffers.push(data);}
  const bytes=Buffer.concat(buffers);const source=new TextDecoder('utf-8',{fatal:true}).decode(bytes);
  const deadline=Date.now()+75000;let ast;
  try{ast=acorn.parse(source,{ecmaVersion:'latest',sourceType:'module',allowHashBang:true});}
  catch(e){return {status:'NOT_OBSERVED',code:'AST_SYNTAX_NOT_PARSED',offset:Number.isSafeInteger(e.pos)?e.pos:null};}
  const parent=new WeakMap(),scopeFor=new WeakMap(),ownerFn=new WeakMap();
  const scopes=[],functions=new Map(),bindings=new Map(),targets=[],calls=[];let nodeCount=0,limited=false;
  const makeScope=(node,up,kind)=>{const s={id:`scope_${node.start}_${kind}`,node,up,kind,names:new Map()};scopes.push(s);return s;};
  const top=makeScope(ast,null,'program');
  const stack=[{node:ast,scope:top,fn:null,parent:null,enter:true}];
  while(stack.length){
    const item=stack.pop(),node=item.node;if(++nodeCount>2200000||Date.now()>deadline)throw new Error('AST_TRAVERSAL_LIMIT');
    let scope=item.scope,fn=item.fn;
    if(item.parent)parent.set(node,item.parent);
    if(node!==ast&&FUNCTION_TYPES.has(node.type)){scope=makeScope(node,scope,'function');fn=node;functions.set(node.start,{node,scope});}
    else if(node!==ast&&['BlockStatement','CatchClause','ForStatement','ForInStatement','ForOfStatement','SwitchStatement','StaticBlock'].includes(node.type))scope=makeScope(node,scope,'block');
    scopeFor.set(node,scope);ownerFn.set(node,fn);
    if(node.type==='CallExpression'||node.type==='NewExpression')calls.push(node);
    const name=node.type==='Literal'&&typeof node.value==='string'?node.value:node.type==='Identifier'?node.name:node.type==='MemberExpression'?memberName(node):null;
    if(PRIMARY.has(name))targets.push({marker:name,node});
    const cs=children(node);for(let i=cs.length-1;i>=0;i--)stack.push({node:cs[i],scope,fn,parent:node});
  }
  const bind=(scope,name,definition,kind)=>{
    if(!name)return null;let b=scope.names.get(name);
    if(!b){b={id:`binding_${sha(scope.id+'|'+name).slice(0,20)}`,name,scope,defs:[]};scope.names.set(name,b);bindings.set(b.id,b);}
    if(b.defs.length<16)b.defs.push({...definition,kind});else limited=true;return b;
  };
  const lookup=(scope,name)=>{for(let s=scope;s;s=s.up)if(s.names.has(name))return s.names.get(name);return null;};
  const functionScope=s=>{while(s&&s.kind==='block')s=s.up;return s;};
  const pattern=(p,scope,expr,kind,selector=[])=>{
    if(!p)return;
    if(p.type==='Identifier'){bind(scope,p.name,{node:p,expr,selector},kind);return;}
    if(p.type==='AssignmentPattern'){pattern(p.left,scope,expr||p.right,kind,selector);return;}
    if(p.type==='RestElement'){pattern(p.argument,scope,expr,kind,[...selector,'REST']);return;}
    if(p.type==='ObjectPattern'){for(const prop of p.properties){if(prop.type==='RestElement')pattern(prop.argument,scope,expr,kind,[...selector,'REST']);else pattern(prop.value,scope,expr,kind,[...selector,propName(prop.key)||'COMPUTED']);}return;}
    if(p.type==='ArrayPattern')p.elements.forEach((part,i)=>pattern(part,scope,expr,kind,[...selector,`INDEX_${i}`]));
  };
  // Declare lexical bindings before resolving usages; parameters shadow globals.
  const pushChildren=(work,n)=>{for(const c of children(n))work.push(c);};
  const tick=()=>{if(Date.now()>deadline)throw new Error('AST_TRAVERSAL_LIMIT');};
  const nodes=[ast];while(nodes.length){tick();const n=nodes.pop(),s=scopeFor.get(n);pushChildren(nodes,n);
    if(n.type==='VariableDeclaration')for(const d of n.declarations)pattern(d.id,n.kind==='var'?functionScope(s):s,d.init,n.kind);
    if(n.type==='FunctionDeclaration'&&n.id)bind(scopeFor.get(parent.get(n))||top,n.id.name,{node:n,expr:n,selector:[]},'function');
    if(FUNCTION_TYPES.has(n.type)){if(n.type==='FunctionExpression'&&n.id)bind(s,n.id.name,{node:n,expr:n,selector:[]},'function-self');n.params.forEach((p,i)=>pattern(p,s,null,`parameter_${i}`));}
    if(n.type==='CatchClause')pattern(n.param,s,null,'catch-parameter');
    if(n.type==='ImportDeclaration')for(const spec of n.specifiers)bind(s,spec.local.name,{node:spec,expr:n,selector:[spec.imported?propName(spec.imported):spec.type]},'import');
  }
  const assignments=[ast];while(assignments.length){tick();const n=assignments.pop();pushChildren(assignments,n);
    if(n.type==='AssignmentExpression'&&n.left.type==='Identifier'){const b=lookup(scopeFor.get(n),n.left.name);if(b&&b.defs.length<16)b.defs.push({node:n,expr:n.right,selector:[],kind:'assignment'});else if(b)limited=true;}
  }
  const neededBindings=new Set(),neededFunctions=new Set();let shapeCount=0;
  const label=(name,kind='UnknownProperty')=>KNOWN_PROPS.has(name)?{kind:'KnownProperty',value:name}:sym(name,kind);
  const ref=node=>{const b=lookup(scopeFor.get(node),node.name);if(b){neededBindings.add(b.id);return {kind:'BindingReference',id:b.id};}return GLOBALS.has(node.name)?{kind:'KnownGlobal',value:node.name}:sym(node.name,'UnresolvedIdentifier');};
  const fnRef=node=>{neededFunctions.add(node.start);return {kind:'FunctionReference',id:`function_${node.start}`,at:position(node)};};
  const shape=(n,depth=0)=>{
    if(!n)return {kind:'Absent'};if(++shapeCount>40000||depth>9){limited=true;return {kind:'BoundedShapeNotExpanded',nodeType:n.type,at:position(n)};}
    switch(n.type){
      case 'Identifier':return ref(n);
      case 'Literal':
        if(typeof n.value==='string')return KNOWN_STRINGS.has(n.value)?{kind:'KnownLiteral',value:n.value}:shortCut(n.value)||{kind:'UnknownString',sha256:sha(n.value),bytes:Buffer.byteLength(n.value)};
        if(n.value===null||typeof n.value==='boolean'||(typeof n.value==='number'&&[-1,0,1].includes(n.value)))return {kind:'KnownScalar',value:n.value};
        return {kind:n.regex?'RegExpLiteral':'OtherLiteral',sha256:sha(String(n.raw||n.value))};
      case 'MemberExpression':return {kind:'Member',object:shape(n.object,depth+1),property:memberName(n)!==null?label(memberName(n)):shape(n.property,depth+1),computed:n.computed};
      case 'CallExpression':case 'NewExpression':if(n.arguments.length>8)limited=true;return {kind:n.type,callee:shape(n.callee,depth+1),arguments:n.arguments.slice(0,8).map(a=>shape(a,depth+1)),argumentCount:n.arguments.length,at:position(n)};
      case 'FunctionDeclaration':case 'FunctionExpression':case 'ArrowFunctionExpression':return fnRef(n);
      case 'ConditionalExpression':return {kind:n.type,test:shape(n.test,depth+1),consequent:shape(n.consequent,depth+1),alternate:shape(n.alternate,depth+1)};
      case 'LogicalExpression':case 'BinaryExpression':return {kind:n.type,operator:n.operator,left:shape(n.left,depth+1),right:shape(n.right,depth+1)};
      case 'UnaryExpression':case 'UpdateExpression':return {kind:n.type,operator:n.operator,argument:shape(n.argument,depth+1)};
      case 'AssignmentExpression':return {kind:n.type,operator:n.operator,left:shape(n.left,depth+1),right:shape(n.right,depth+1)};
      case 'SequenceExpression':if(n.expressions.length>8)limited=true;return {kind:n.type,expressions:n.expressions.slice(0,8).map(x=>shape(x,depth+1)),count:n.expressions.length};
      case 'ObjectExpression':if(n.properties.length>12)limited=true;return {kind:n.type,properties:n.properties.slice(0,12).map(p=>p.type==='Property'?{key:propName(p.key)!==null?label(propName(p.key)):shape(p.key,depth+1),value:shape(p.value,depth+1)}:{kind:p.type}),count:n.properties.length};
      case 'ArrayExpression':if(n.elements.length>8)limited=true;return {kind:n.type,elements:n.elements.slice(0,8).map(x=>shape(x,depth+1)),count:n.elements.length};
      case 'AwaitExpression':case 'ChainExpression':return {kind:n.type,expression:shape(n.argument||n.expression,depth+1)};
      case 'TemplateLiteral':if(n.quasis.length>9||n.expressions.length>8)limited=true;return {kind:n.type,staticParts:n.quasis.slice(0,9).map(x=>KNOWN_STRINGS.has(x.value.cooked)?{kind:'KnownLiteral',value:x.value.cooked}:{kind:'UnknownString',sha256:sha(x.value.raw),bytes:Buffer.byteLength(x.value.raw)}),expressions:n.expressions.slice(0,8).map(x=>shape(x,depth+1))};
      case 'ImportDeclaration':return {kind:n.type,source:shape(n.source,depth+1)};
      default:return {kind:'UnexpandedSyntax',nodeType:n.type,at:position(n)};
    }
  };
  const guards=node=>{const result=[];for(let child=node,p=parent.get(node);p&&result.length<8;child=p,p=parent.get(p)){
    if(p.type==='IfStatement')result.push({kind:'IfAncestor',branch:child===p.test?'test':child===p.consequent?'consequent':'alternate',test:shape(p.test)});
    if(p.type==='ConditionalExpression')result.push({kind:'ConditionalAncestor',branch:child===p.test?'test':child===p.consequent?'consequent':'alternate',test:shape(p.test)});
    if(p.type==='LogicalExpression')result.push({kind:'LogicalAncestor',side:child===p.right?'right':'left',operator:p.operator,left:shape(p.left)});
  }return result;};
  const context=node=>{
    const chain=[];let statement=null,menu=null;
    for(let p=node;p&&chain.length<10;p=parent.get(p)){
      if(['CallExpression','NewExpression','VariableDeclarator','ReturnStatement','AssignmentExpression'].includes(p.type))chain.push({nodeType:p.type,at:position(p),shape:shape(p.type==='VariableDeclarator'?p.init:p.type==='ReturnStatement'?p.argument:p)});
      if(p.type==='ObjectExpression'&&p.properties.some(x=>x.type==='Property'&&['accelerator','role'].includes(propName(x.key))))menu=p;
      if(p.type.endsWith('Statement')&&!statement)statement=position(p);
      if(FUNCTION_TYPES.has(p.type))break;
    }
    const fn=ownerFn.get(node);if(fn)neededFunctions.add(fn.start);
    return {enclosingFunction:fn?`function_${fn.start}`:null,statement,expressionChain:chain,guards:guards(node),menu:menu?{at:position(menu),properties:menu.properties.filter(p=>p.type==='Property'&&['role','accelerator','enabled','visible','click'].includes(propName(p.key))).map(p=>({property:propName(p.key),value:shape(p.value)}))}:null};
  };
  const sites=[];const seen=new Set();
  for(const target of targets){const key=target.marker+'|'+target.node.start;if(seen.has(key))continue;seen.add(key);if(sites.length>=256){limited=true;break;}const p=parent.get(target.node);sites.push({marker:target.marker,nodeType:target.node.type,at:position(target.node),syntaxContext:p?.type||null,expressionShape:shape(p?.type==='MemberExpression'&&p.property===target.node?p:target.node),...context(target.node)});}
  const apiCalls=[];for(const call of calls){const name=memberName(call.callee);if(!API.has(name))continue;
    if(['getPath','setPath'].includes(name)&&!call.arguments.some(x=>x.type==='Literal'&&['userData','appData','home'].includes(x.value)))continue;
    if(apiCalls.length>=128){limited=true;break;}apiCalls.push({method:name,at:position(call),call:shape(call),...context(call)});
  }
  const bindingFacts=[],functionFacts=[];const doneBindings=new Set(),doneFunctions=new Set();
  for(let round=0;round<24;round++){tick();
    let work=0;
    for(const id of [...neededBindings]){if(doneBindings.has(id))continue;if(bindingFacts.length>=512){limited=true;break;}doneBindings.add(id);const b=bindings.get(id);if(!b)continue;work++;
      bindingFacts.push({id,scope:b.scope.id,nameSHA256:sha(b.name),definitions:b.defs.map(d=>({kind:d.kind,at:position(d.node),selector:d.selector.map(x=>KNOWN_PROPS.has(x)?{kind:'KnownProperty',value:x}:sym(x,'UnknownSelector')),value:shape(d.expr)})),multipleDefinitions:b.defs.length>1,controlFlowOrderProven:false});
    }
    for(const start of [...neededFunctions]){if(doneFunctions.has(start))continue;if(functionFacts.length>=128){limited=true;break;}doneFunctions.add(start);const info=functions.get(start);if(!info)continue;work++;
      const returns=[],relevant=[];const walk=[info.node.body];while(walk.length){tick();const n=walk.pop();if(!n)continue;if(FUNCTION_TYPES.has(n.type))continue;
        if(n.type==='ReturnStatement'&&returns.length<24)returns.push({at:position(n),value:shape(n.argument),guards:guards(n)});
        if(n.type==='CallExpression'&&API.has(memberName(n.callee))&&relevant.length<16)relevant.push({at:position(n),call:shape(n),guards:guards(n)});
        pushChildren(walk,n);
      }
      if(info.node.type==='ArrowFunctionExpression'&&info.node.body.type!=='BlockStatement')returns.push({implicit:true,value:shape(info.node.body)});
      functionFacts.push({id:`function_${start}`,at:position(info.node),returns,relevantApiCalls:relevant,parameterBindings:info.node.params.map((p,i)=>({index:i,shape:shape(p)})),executionProven:false});
    }
    if(!work)break;if(round===23)limited=true;
  }
  const moduleLinks=[];for(const n of ast.body){
    if(n.type==='ImportDeclaration')for(const spec of n.specifiers)moduleLinks.push({kind:'Import',at:position(spec),source:shape(n.source),local:ref(spec.local),importedNameSHA256:sha(spec.imported?propName(spec.imported):spec.type)});
    if(n.type==='ExportNamedDeclaration')for(const spec of n.specifiers||[])moduleLinks.push({kind:'Export',at:position(spec),exportedNameSHA256:sha(propName(spec.exported)),local:ref(spec.local)});
  }
  if(moduleLinks.length>256)limited=true;
  const result={schema:'hongai.factory-config-ast.v1',status:limited?'STATIC_AST_RELATIONSHIPS_LIMITED':'STATIC_AST_RELATIONSHIPS_OBSERVED',evidenceLevel:'BOUNDED_LEXICAL_BINDING_AND_CALL_SHAPES_NOT_EXECUTION_OR_COMPLETE_DATAFLOW',offsetUnit:'UTF16_CODE_UNIT_NOT_BYTE_OFFSET',factoryEntry:fixture?null:entry,syntheticFixture:fixture,entryBytes:bytes.length,entrySHA256:sha(bytes),parser:{name:'acorn',version:'8.15.0',moduleSHA256:PARSER_SHA},nodeCount,sites,apiCalls,bindingFacts,functionFacts,moduleLinks:moduleLinks.slice(0,256),limitsReached:limited,unknownStringsExported:false,vendorJavaScriptExportedOrExecuted:false,officialClientLaunched:false,configurationPathConfirmedByExecution:false,nativeModelConsumed:false,fullEnvironmentAccepted:false};
  const output=JSON.stringify(result);if(Buffer.byteLength(output)>1500000)throw new Error('AST_METADATA_OUTPUT_LIMIT');
  return result;
}

try{const result=await main();process.stdout.write(JSON.stringify(result));if(result.status==='NOT_OBSERVED')process.exitCode=2;}
catch(error){const allowed=/^AST_[A-Z0-9_]+$/.test(error?.message||'');process.stdout.write(JSON.stringify({schema:'hongai.factory-config-ast.v1',status:'NOT_OBSERVED',code:allowed?error.message:'AST_ANALYSIS_UNAVAILABLE',vendorJavaScriptExportedOrExecuted:false,configurationPathConfirmedByExecution:false,nativeModelConsumed:false,fullEnvironmentAccepted:false}));process.exitCode=2;}
