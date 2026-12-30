// Pages import from './mock.js' (design-preview name kept so page
// code stays untouched). Implementation is the LIVE backend layer
// (live.js); when hidden demo mode is on, the same export surface
// serves clearly-labelled sample data from demo.js instead.
// Auth always stays live — demo is toggled after sign-in.
import * as live from './live.js';
import {clearCache} from './cache.js';

// Hidden demo flag (Alt+Shift+D / 5 logo clicks), persisted like the
// old console. Sample data itself lazy-loads only when demo is on,
// so live users never download it.
const DEMO_KEY='xdr-demo-mode';
let demo=false;
try{demo=localStorage.getItem(DEMO_KEY)==='1';}catch{}
export const isDemo=()=>demo;
export function setDemo(on){ demo=!!on;
  try{localStorage.setItem(DEMO_KEY,demo?'1':'0');}catch{}
  clearCache(); return demo; }
let demoMod=null;
export const {login,logout,me,getBranding,srcLabel,FEED_POOL,invalidateCompliance}=live;

const pick=name=>async(...args)=>{
  if(isDemo()){ demoMod=demoMod||await import('./demo.js');
    if(demoMod.demoData[name])return demoMod.demoData[name](...args); }
  return live[name](...args); };

export const needsReviewCount=()=>isDemo()?9:live.needsReviewCount();
export const fetchNeedsReviewCount=pick('fetchNeedsReviewCount');
export const getAlerts=pick('getAlerts');
export const getAlertFacets=pick('getAlertFacets');
export const getAlertVerdict=pick('getAlertVerdict');
export const reviewAlert=pick('reviewAlert');
export const anomalyFeedback=pick('anomalyFeedback');
export const getOverview=pick('getOverview');
export const getCases=pick('getCases');
export const getCaseDetail=pick('getCaseDetail');
export const createCase=pick('createCase');
export const updateCaseStatus=pick('updateCaseStatus');
export const addCaseNote=pick('addCaseNote');
export const getEndpoints=pick('getEndpoints');
export const getJobs=pick('getJobs');
export const getConnections=pick('getConnections');
export const getNetworkStats=pick('getNetworkStats');
export const getSessions=pick('getSessions');
export const getBlocked=pick('getBlocked');
export const intelAction=pick('intelAction');
export const analyzeIOC=pick('analyzeIOC');
export const getFileAnalysis=pick('getFileAnalysis');
export const submitFileHash=pick('submitFileHash');
export const getCompliance=pick('getCompliance');
export const copilotChat=pick('copilotChat');
export const getIntegrations=pick('getIntegrations');
export const getRules=pick('getRules');
export const getVulnerabilities=pick('getVulnerabilities');
export const getAdmin=pick('getAdmin');
export const createUser=pick('createUser');
export const deleteUser=pick('deleteUser');
export const getRetention=pick('getRetention');
export const saveRetention=pick('saveRetention');
export const saveComplianceSchedule=pick('saveComplianceSchedule');
