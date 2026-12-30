/* Browser integration test against a loopback-only synthetic fixture. Requires Playwright + Chromium. */
const {chromium}=require('playwright');
const assert=require('node:assert/strict');
(async()=>{
 const browser=await chromium.launch({executablePath:process.env.CHROMIUM||undefined,headless:true,args:['--no-sandbox','--disable-dev-shm-usage']});
 try{
  const page=await browser.newPage({viewport:{width:1366,height:900}}),errors=[];
  page.on('pageerror',e=>errors.push(e.message));
  await page.goto(process.env.TEST_URL);
  await page.locator('#loginName').fill('vigilyn-lab');
  await page.locator('#loginPassword').fill('Test-only-password-456!');
  await page.getByRole('button',{name:'Anmelden',exact:true}).click();
  await page.locator('[data-page=behavior]').waitFor({state:'visible'});
  await page.locator('[data-page=behavior]').click();
  await page.getByRole('button',{name:'Laborgerät',exact:true}).waitFor();
  await page.getByRole('button',{name:'Laborgerät',exact:true}).click();
  await page.locator('.behavior-graph svg').waitFor();
  await page.getByText('Letzte auffällige Abweichung',{exact:false}).waitFor();
  assert.equal(await page.locator('#behaviorTrain').count(),1);
  await page.setViewportSize({width:390,height:844});
  assert.equal(await page.evaluate(()=>document.documentElement.scrollWidth>window.innerWidth),false,'behavior mobile overflow');
  if(process.env.TEST_SCREENSHOT)await page.screenshot({path:process.env.TEST_SCREENSHOT,fullPage:true});
  await page.setViewportSize({width:1366,height:900});
  await page.locator('[data-page=updates]').click();
  await page.locator('#updateWindowEnabled').waitFor();
  await page.locator('#updateWindowEnabled').check();
  await page.locator('#updateWindowStart').fill('20:00');
  await page.locator('#updateWindowDuration').fill('120');
  await page.locator('#updateWindowPassword').fill('Test-only-password-456!');
  await page.locator('#updateWindow button[type=submit]').click();
  await page.locator('#updateWindows').getByText(/20:00 UTC/).waitFor();
  await page.setViewportSize({width:390,height:844});
  assert.equal(await page.evaluate(()=>document.documentElement.scrollWidth>window.innerWidth),false,'updates mobile overflow');
  assert.deepEqual(errors,[]);
  console.log('Browser: live behavior detail, chart, model form, real policy save and responsive mobile layouts passed.');
 }finally{await browser.close()}
})().catch(e=>{console.error(e);process.exit(1)});
